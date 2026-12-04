# Desktop ⇄ Identity wire contract (for Wave 16B)

The base URL is the site origin. Every body is JSON (`Content-Type: application/json`).
Every response sets `Cache-Control: no-store`.

## Identifiers

| Field | Rule |
| --- | --- |
| `device_id` | tamma-brain `is_valid_id`: 1–128 bytes of `[A-Za-z0-9._:-]` |
| `key_thumbprint` | `base64url_nopad(SHA-256(raw 32-byte Ed25519 public key))`, which is exactly 43 chars. Same value as tamma-brain `key_thumbprint()` and the JWT `cnf.jkt`. |
| `user_code` | `XXXX-XXXX` from the alphabet `BCDFGHJKLMNPQRSTVWXZ`. Input is case- and hyphen-insensitive. |

## Device authorization (RFC 8628)

### `POST /api/v1/device/start`
Request: `{ "device_id", "key_thumbprint", "label"? }` (`label` ≤ 64 chars, control and bidi characters stripped)

`200`:
```json
{ "device_code": "<43-char b64url>", "user_code": "BCDF-GHJK",
  "verification_uri": "<origin>/device",
  "verification_uri_complete": "<origin>/device?code=BCDF-GHJK",
  "expires_in": 600, "interval": 5 }
```
`400 { "error": "invalid_device_id" | "invalid_key_thumbprint" | "invalid_label" | "invalid_request" }`

### `POST /api/v1/device/poll`
Request: `{ "device_code", "device_id", "key_thumbprint" }`. The `device_id` and
`key_thumbprint` must match the values sent to `start`. They're compared in
constant time.

`200`, one of:
- `{ "status": "pending" }`
- `{ "status": "slow_down", "interval": 10 }`: you polled sooner than `interval` seconds (1 s jitter allowed). Back off.
- `{ "status": "denied" }`, plus `"reason": "device_revoked" | "device_key_conflict"` when the device id is tombstoned or already bound to a different key
- `{ "status": "expired" }`: the code expired or was already redeemed
- `{ "status": "approved", "seat_jwt", "refresh_token", "expires_at_ms", "seat_tier", "tamma_ai_enabled", "brain_url" }`

`400 { "error": "invalid_grant" }`: unknown code, or a device/key mismatch.
`401 { "error": "invalid_grant" }`: the approved account no longer exists or has an invalid seat tier.
`503 { "error": "issuer_unavailable" }`: the signing keys are misconfigured.

### `POST /api/v1/device/approve` · `POST /api/v1/device/deny`
These are browser-only. They need the session cookie and the CSRF token (`X-CSRF-Token` header or a `csrf_token` form field).
Request: `{ "user_code" }`. Responses: `200 { "status": "approved" | "denied" }`, `404` if the code isn't pending, `401` without a session, `403` on a CSRF failure.

## Tokens

### `POST /api/v1/token/refresh`
Request: `{ "refresh_token", "device_id", "key_thumbprint" }`

`200 { "seat_jwt", "refresh_token", "expires_at_ms", "seat_tier", "tamma_ai_enabled" }`

- **Rotation:** the old refresh token stops working as soon as it's used. Store the new one atomically.
- **Replay detection:** presenting a token that was already rotated revokes the whole device and returns `401 { "error": "refresh_token_reused" }`. The device must re-run the device flow with a **new** `device_id`, because revoked ids are tombstoned, here and in tamma-brain.
- Entitlement is resolved **live** on every refresh from the stored D1 billing columns (`accounts.seat_tier`, `accounts.tamma_ai_enabled`) into effective JWT claims, so Stripe changes take effect at the next refresh: paid accounts reflect their stored tier and AI flag; `free` accounts mint `seat_tier: "free"` with `tamma_ai_enabled: true` for Tamma AI Lite (or `seat_tier: "pro"` with `tamma_ai_enabled: true` while `BETA_PROGRAM=on`, including for canceled/unpaid accounts); test seats always follow `test_seats.plan`.
- `401 { "error": "invalid_grant" }`: the token is unknown, expired (30-day sliding window) or revoked, the device/key doesn't match, or the account is missing or has an invalid seat tier.

### `POST /api/v1/token/revoke`
Request: `{ "refresh_token", "device_id", "key_thumbprint" }` → `200 { "revoked": true | false }`.

## Test seats

Owner-made benchmark seats sign in with `POST /api/v1/test-seats/enroll`
instead of the device flow, and their refreshes need a key proof. See
[TEST-SEATS.md](TEST-SEATS.md).

## Seat JWT

Compact JWS, verified by `tamma-brain-core::auth::SeatVerifier`:

```
header  {"alg":"EdDSA","typ":"JWT","kid":"<kid>"}
payload {"iss":"tamma-desktop-id","aud":"tamma-brain","sub":"<user id>","tid":"<account id>",
         "iat":<s>,"nbf":<s>,"exp":<s>,"seat_tier":"free|pro|team|enterprise",
         "tamma_ai_enabled":<bool>,"surface":"desktop","cnf":{"jkt":"<key_thumbprint>"}}
sig     Ed25519(ASCII(b64url(header) "." b64url(payload)))
```

- A test seat's token also has `"test_seat":true`. Customers' tokens never have the field ([TEST-SEATS.md](TEST-SEATS.md)).
- `sub` is the seat (user) id and `tid` is the tenant (account) id. Both satisfy `is_valid_id`.
- Free seats mint `seat_tier: "free"` with `tamma_ai_enabled: true` for Tamma AI Lite (or `seat_tier: "pro"` with `tamma_ai_enabled: true` for real free accounts while `BETA_PROGRAM=on`); full Tamma Brain still rejects `seat_tier: "free"` via `SeatClaims::has_tamma_ai`.
- `expires_at_ms == exp * 1000`. The lifetime comes from `SEAT_JWT_TTL_SECONDS` (default 900).
- Public keys: `GET /.well-known/tamma-seat-keys.json` →
  `{ "issuer", "audience", "active_kid", "keys": [{ "kid", "alg": "EdDSA", "public_key_b64url" }], "tamma_brain_seat_pubkeys" }`.
