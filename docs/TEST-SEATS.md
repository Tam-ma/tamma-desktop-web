# Test seats

A test seat is a seat the platform owner makes for benchmarks. It has no
GitHub, Google or email sign-in behind it, it is never billed, and it is kept
out of analytics. It signs in once, on one machine, with a one-time
enrollment code. After that it refreshes like any Desktop device.

## Who can do what

| Action | Who | How |
| --- | --- | --- |
| Make a test seat (`free` or `paid`) | Platform admin (`ADMIN_EMAILS`) | `/admin` → **Test seats** → **Make a test seat**, or `POST /api/v1/admin/test-seats { label, plan }` |
| Change its plan | Platform admin | **Set plan**, or `POST /api/v1/admin/test-seats/:accountId/plan { plan }` |
| Get an enrollment code | Platform admin **with a fresh sign-in** (email link or Google re-login in the last 10 minutes) | **Enrollment code**, or `POST /api/v1/admin/test-seats/:accountId/enrollment-code` |
| Revoke it | Platform admin | **Revoke for good**, or `POST /api/v1/admin/test-seats/:accountId/revoke` |
| List them | Platform admin | `/admin#test-seats`, or `GET /api/v1/admin/test-seats` |

Every admin POST needs the session cookie and the CSRF token, like the rest of
`/api/v1/admin`.

- `paid` means `seat_tier: "pro"` with Tamma AI. `free` means `seat_tier: "free"` without it.
- The plan comes only from the owner. Stripe never touches a test seat (it has
  no customer), and the beta program does not lift a free test seat to pro.

## Enrollment code

- `tse_` followed by 43 base64url characters (256 random bits).
- It works for 15 minutes and only once. Issuing a new code for the same seat
  stops any older unused one.
- Only `SHA-256(code)` is stored. The code is shown once: in the JSON reply,
  or on a `no-store` page after the admin form. It is never in a URL, a log or
  an event.
- Hand it to the bench machine through a file or stdin. Never on a command
  line, never in an environment variable.

## Enrolment: `POST /api/v1/test-seats/enroll`

The bench machine makes its Ed25519 device key locally and proves it holds it.

Body: `{ "enrollment_code", "device_id", "key_thumbprint", "label"? }`

Headers, in the same format as device writes (`src/lib/device-auth.ts`):

- `x-tamma-device-key`: the raw 32-byte public key, base64url. It must hash to `key_thumbprint`.
- `x-tamma-dpop`: `b64url(payload).b64url(sig)`, signed by that key, with
  `payload = { htm: "POST", htu: "/api/v1/test-seats/enroll", iat_ms, jti, device_id, ath }`
  and `ath = b64url(SHA-256(enrollment_code))`. `iat_ms` must be within 60 s.
  The `jti` is single use.

Replies:

- `200`: `{ "status": "approved", "seat_jwt", "refresh_token", "expires_at_ms", "seat_tier", "tamma_ai_enabled", "brain_url", "test_seat": true }`
  (the same shape as an approved device poll).
- `400 { "error": "invalid_request" }`: a malformed body.
- `400 { "error": "invalid_grant" }`: the code is unknown, used, expired,
  replaced, or its seat is revoked. These all look the same.
- `401 { "error": "invalid_proof" }`: the key proof is missing or wrong. The
  code is not used up. The proof is only checked here; nothing is written.
- `401 { "error": "proof_replayed" }`: the proof's `jti` was used before. The
  `jti` is recorded only once the code matches a live one, so a request with
  an unknown code costs one read and no write.
- `429 { "error": "slow_down" }` with `Retry-After`: only when the optional
  `TEST_SEAT_ENROLL_LIMITER` binding is set (see [DEPLOY.md](DEPLOY.md)).
- `409 { "error": "denied", "reason": "device_revoked" | "device_key_conflict" }`:
  the device id was revoked before, or is bound to another key. Use a new
  device id. The code is not used up.

A test seat keeps one device. Enrolling a new device revokes the previous one.

The device row is written only while the seat is live. A revocation that
lands mid-enrolment therefore leaves no active device, and the request
answers `400 invalid_grant`.

## Seat token

Test seats' seat tokens carry `"test_seat": true`. Customers' tokens never
have the field. tamma-brain then:

- applies a second, much smaller rate limit to the seat (30 burst, 5/s by default),
- marks the seat's audit events with `test_seat: true`,
- counts its runs and children under `test_seat_runs_started` /
  `test_seat_children_spawned`, not in the customer totals.

## Refresh

`POST /api/v1/token/refresh` works as in [WIRE-CONTRACT.md](WIRE-CONTRACT.md),
with two extra rules for a test seat's device:

- It must send `x-tamma-device-key` and `x-tamma-dpop` with
  `htu: "/api/v1/token/refresh"` and `ath = b64url(SHA-256(refresh_token))`.
  Without a valid proof the answer is `401 { "error": "invalid_proof" }`, and
  the refresh value is **not** used up.
- At most one refresh every 10 s. A refresh sooner answers
  `429 { "error": "slow_down" }` with `Retry-After`, and the value is not used up.

Customers' devices may send the same headers. They are ignored there.

## Revocation

One admin action. It is permanent and idempotent:

- the test seat is marked revoked, so nothing can be minted for it again;
- every device is revoked and its refresh value deleted, so the next refresh fails;
- unused codes, sessions and device-flow requests are deleted;
- tamma-brain is told to revoke each device and erase the seat (an
  `erasure_jobs` row). The erase stops every Brain request at once, including
  with a seat token that has not expired yet, and blocks new device
  registration for the token lifetime. If tamma-brain is unreachable, the reply
  says `brain_notified: false` and the hourly cron retries until it confirms.

## Never in events or logs

`test_seat_events` holds ids and closed codes only: `created`, `plan_set`,
`code_issued`, `enrolled`, `enroll_refused` (with `device_revoked` or
`device_key_conflict`) and `revoked`, plus the admin's user id and the device
id. Never an email, a code, a key or a token.

## Data

Migration `0006_test_seats.sql` adds `test_seats`,
`test_seat_enrollment_codes` and `test_seat_events`. It does not change any
existing table. A test seat is still an ordinary `users` + `accounts` pair, so
every seat check works unchanged. Its `users.email` is a random
`@test-seat.invalid` address (reserved, never deliverable), it has no row in
`login_methods` (no way to sign in), and no browser session can ever load for it.
