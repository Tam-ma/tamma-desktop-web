# Action levels: the account document and its API (for Tamma Desktop)

Action levels v2 lets each person override the shipped level of an action on their
account (decision 18), label MCP tools Tamma can't classify (owner answer v2-6), and
records that they finished the tutorial (decision 19). All three live in **one
document per account**, `tamma.action-overrides/1`. This site is the source of truth.
Each device keeps a cached copy, works offline from it, and records the revision it
used on every decision.

The base URL is the site origin. Bodies are JSON. Every response sets
`Cache-Control: no-store`. Identifiers follow [WIRE-CONTRACT.md](WIRE-CONTRACT.md).

## The document

```json
{
  "schema": "tamma.action-overrides/1",
  "account": "acct_…",
  "revision": 14,
  "matrix_version": 2,
  "override": [
    { "id": "git.push", "level": 40, "shipped_seen": 60,
      "set_at": "2026-12-01T10:00:00.000Z", "set_on": "web" },
    { "id": "deploy.production", "level": 95, "shipped_seen": 101,
      "acknowledged": "always-ask-warning/1",
      "set_at": "2026-12-01T10:05:00.000Z", "set_on": "desktop" }
  ],
  "mcp_label": [
    { "server": "acme-crm-mcp", "tool": "sync_contacts", "pin": "sha256:…", "label": "changes",
      "set_at": "2026-12-01T10:09:00.000Z", "set_on": "desktop" }
  ],
  "tutorial": {
    "version": 1,
    "tick_ai_mistakes": true,
    "tick_default_level": true,
    "tick_turn_on": true,
    "chosen_level": 75,
    "completed_at": "2026-12-01T09:50:00.000Z",
    "set_on": "desktop"
  },
  "updated_at": "2026-12-01T10:09:00.000Z"
}
```

- `override` and `mcp_label` are the TOML `[[override]]` and `[[mcp_label]]` tables of
  §10, as JSON arrays. An account with no document gets `revision: 0`, empty lists,
  `tutorial: null` and `updated_at: null`.
- **The tutorial is in the same document**, so it shares the revision, the sync and the
  writer rules. `tutorial` is `null` until it is finished. It records what §13 asks for:
  the ticks on screens 2 (`tick_ai_mistakes`), 5 (`tick_default_level`) and 12
  (`tick_turn_on`), the screen-11 choice (`chosen_level`, 0–100), the tutorial
  `version` and the time (`completed_at`). All three ticks must be `true`.
- `set_at`, `set_on` and `completed_at` are set by the server when an entry changes.
  Values sent by a client are ignored. Unchanged entries keep their original values.
- `label` is `reads`, `changes` or `deletes` ("can delete"). An MCP label is keyed by
  `server` + `tool`. A different `pin` counts as a different tool.

### What the server refuses (requirement R4)

| Rule | Error |
| --- | --- |
| An override names `governance.change`, `fs.write.agent_permissions` or `account.credentials.change`, at any level | `403 { "error": "locked_action", "id" }` |
| `level` (or `shipped_seen`) is not a whole number from 1 to 101 | `400 { "error": "invalid_level", "id" }` |
| A changed override takes an always-ask action (shipped 101) to 100 or lower without `acknowledged` = `always-ask-warning/<n>`, where n is at least the version this server ships (`1` today) | `400 { "error": "acknowledgement_required", "id" }` |
| The same id, or the same MCP server + tool, twice | `400 { "error": "duplicate_entry", "id" }` |
| A tutorial without all three ticks, or with `chosen_level` outside 0–100 | `400 { "error": "invalid_tutorial", "detail" }` |
| A bad MCP label | `400 { "error": "invalid_mcp_label", "detail" }` |
| Anything else malformed (no `matrix_version`, wrong types, more than 1000 entries) | `400 { "error": "invalid_document", "detail" }` |

**Ids from a newer matrix are kept.** An id this server's matrix doesn't know is
stored and returned as sent. The server still refuses the locked ids and bad levels.
For an unknown id it uses `shipped_seen` to decide whether `acknowledged` is required
(missing `shipped_seen` counts as 101). To decide whether a change *loosens*, it never
trusts `shipped_seen`: it treats an unknown action as always-ask. So lowering an
unknown action needs a confirmation and a fresh sign-in. Setting one to 101, or leaving
it unchanged, doesn't.

An existing entry that is sent back unchanged is not checked again for
`acknowledged`. If the shipped level has since become 101, clients treat that entry as
suspended (§10). The server does the same when it works out whether a change loosens.

## Device authentication

Every device call carries three headers:

| Header | Value |
| --- | --- |
| `Authorization` | `Bearer <seat JWT>`, the token the device flow and `/token/refresh` issue |
| `x-tamma-dpop` | `<payload b64url>.<signature b64url>`, in the same format tamma-brain uses (`DeviceIdentity::sign_dpop`) |
| `x-tamma-device-key` | The device's raw 32-byte Ed25519 public key, b64url without padding |

The payload is `{ "htm", "htu", "iat_ms", "jti", "device_id", "ath" }`:

- `htm` is the HTTP method in upper case.
- `htu` is the request **path** only, for example `/api/v1/action-levels`.
- `iat_ms` must be within 60 s of the server's clock.
- `jti` is 16–64 characters of `[A-Za-z0-9_-]`, new for every request.
- `device_id` is the enrolled device id.
- `ath` is `b64url(SHA-256(seat JWT))`.

The signature is Ed25519 over the ASCII payload segment. This site stores only the
key's thumbprint, so it needs the public key in its own header. The key must hash to
the JWT's `cnf.jkt`. The device must still be enrolled, not revoked, on the JWT's
account (`tid`), for the JWT's person (`sub`), with that key. On writes (`PUT` and
`POST …/confirmations`) a `jti` can be used only once.

The account always comes from the seat token. There is no account parameter, so a
device on account A can't read or write account B.

Device auth errors: `401 { "error": "unauthenticated" }` (no token, or a bad or
expired one), `401 invalid_proof`, `401 proof_replayed`, `401 device_revoked`, and
`503 issuer_unavailable`.

## Endpoints

### `GET /api/v1/action-levels`

`200`:
```json
{ "document": { … }, "revision": 14,
  "matrix": { "version": 2, "acknowledge": "always-ask-warning/1",
              "locked": ["governance.change", "fs.write.agent_permissions", "account.credentials.change"] },
  "fresh_sign_in_window_seconds": 600 }
```
Fetch it when the app starts, before a run starts, and on a push notice.

### `PUT /api/v1/action-levels`

Request: `{ "base_revision": 14, "document": { "matrix_version", "override", "mcp_label", "tutorial" }, "confirmation_token"? }`

`document` is the **whole** new document. Only the entries listed are kept. Clients
send `id`, `level`, `shipped_seen`, `acknowledged` for overrides, `server`, `tool`,
`pin`, `label` for labels, and the tutorial fields other than `completed_at` and
`set_on`.

- `200 { "document", "revision", "matrix", "fresh_sign_in_window_seconds", "changed": true }`.
  The change is saved and the revision has gone up by one. Each changed entry wrote
  one audit event.
- `200 { …, "changed": false }`: nothing differed. The revision stays the same.
- `409 { "error": "stale_revision", "document", "revision", … }`: `base_revision` isn't
  the current revision, or another write won the race. Replace your cache with the
  returned document, apply the person's change to it again, and retry. **Don't**
  re-send an old confirmation after a 409. Its fingerprint covers the old base
  revision, so ask for a new one.
- `403 { "error": "confirmation_required", "needs_fresh_sign_in" }`: the write loosens
  something and has no confirmation. See below.
- `403 confirmation_invalid | confirmation_pending | confirmation_denied | confirmation_used | confirmation_mismatch | fresh_sign_in_required`.
- The validation errors in the table above.

### Which writes need the person's confirmation (requirement R1)

A device write **loosens** if it does any of these:

- lowers the effective level of any action;
- adds an MCP label, or changes one to a looser label (`reads` < `changes` < `deletes`);
- records the tutorial as finished, or changes that record.

Unknown actions count as always-ask, and suspended overrides count as 101.

A loosening write must carry a `confirmation_token` that the person approved on this
site. A write that only tightens needs nothing more than device authentication: it
raises levels, resets an override to a shipped level that is no lower, removes labels,
or clears the tutorial. Such a write can only make Tamma ask more.

## The proof of a person: a confirmation clicked on this site

Holding the seat token and the device key is **not** enough to loosen anything. Both
live on the computer, and an agent there might reach them. The only way to get a
usable confirmation is for the signed-in person to click **Confirm** on a page this
site serves, in their own browser. The site's session cookie is `__Host-`, `HttpOnly`
and `SameSite=Lax`, and the button needs the session's CSRF token. A CLI, an MCP tool,
a local socket, background-service IPC or a file can't produce a usable confirmation.

The flow:

1. **The person clicks Save in the app.** The app calls
   `POST /api/v1/action-levels/confirmations` with `{ "base_revision", "document" }`,
   the same body it will `PUT`.
   - `200 { "confirmation_token", "verification_uri_complete", "expires_in": 600, "interval": 3, "needs_fresh_sign_in" }`
   - `400 { "error": "confirmation_not_needed" }`: the change only tightens, so `PUT` it directly.
   - `409 stale_revision`, the validation errors, and `429 too_many_pending` (more
     than 5 open requests on the account).
2. **The app opens `verification_uri_complete` in the system's default browser.**
   Don't use an embedded webview that keeps this site's session cookie in files other
   local processes can read. The page needs the person to be signed in to the same
   account. It lists every change in plain English, shows the §10 warnings, and offers
   **Confirm** and **Decline**. A request from another account shows as "not found".
3. **The app polls** `POST /api/v1/action-levels/confirmations/poll`
   `{ "confirmation_token" }` every `interval` seconds. The reply is
   `200 { "status": "pending" | "approved" | "denied" | "expired" | "used" }`, or
   `404 not_found` for someone else's token.
4. **On `approved`** the app sends `PUT /api/v1/action-levels` with the **same**
   `base_revision` and `document` plus `confirmation_token`.

What the server checks on that `PUT`:

- The confirmation exists and is `approved`.
- It belongs to this account, this `device_id` and this key thumbprint.
- It hasn't expired (10 minutes after step 1) and hasn't been used.
- Its fingerprint matches the change exactly: a SHA-256 over the base revision, the
  matrix version, the sorted overrides (`id`, `level`, `shipped_seen`, `acknowledged`),
  the sorted labels and the tutorial `version` and `chosen_level`.

The confirmation is used up atomically with the write. A different document, a
different base revision or a second use is refused.

The token is 43 base64url characters. Keep it in memory only. The server stores only
SHA-256 hashes of the token and of the `ref` in the link.

**What this doesn't cover.** Something that can drive the person's own signed-in
browser, or a person who clicks Confirm without reading, can still approve. The page
says "Only confirm if you just made this change in the app yourself", and an
always-ask change also needs a fresh sign-in.

## Fresh sign-in (owner answer v2-9)

A change that takes an always-ask action (shipped 101) to automatic (100 or lower)
needs a sign-in within the last **10 minutes** (`fresh_sign_in_window_seconds`). Other
changes, other loosening included, need only the warning. Unknown actions count as
always-ask here.

- **Web:** the session must have been created in the last 10 minutes. If it wasn't,
  the review page shows **Sign in again**, which goes to `/login?reauth=1&next=…`.
  Signing in again replaces the old session, and the person comes back to the same
  page. For Google, a re-auth asks for the password again (`prompt=login`,
  `max_age=0`). An email sign-in link is fresh by nature. GitHub can't be told to ask
  again: if the browser is still signed in to GitHub, that sign-in counts.
- **Device:** the confirmation tells you in advance (`needs_fresh_sign_in: true`). If
  the browser session is older than 10 minutes, the confirm page shows **Sign in
  again** instead of **Confirm** and returns to the same request afterwards. Approving
  records the session's sign-in time. On the `PUT`, the server needs these two things:
  - the approval came within 10 minutes of that sign-in;
  - the write came within 10 minutes of the approval.
  
  If either fails: `403 fresh_sign_in_required`. Desktop does nothing extra: it opens
  the link and polls, as for any confirmation.

## Web writes (the /account page)

The browser endpoint is `POST /api/v1/action-levels/web/set`. It needs the session
cookie and CSRF (a `csrf_token` field or an `X-CSRF-Token` header).

Fields: `revision`, `id`, then `level` (1–101) or `reset=1`, plus optional
`acknowledged` and `confirmed=1`.

- A form post redirects to `/account?al=saved|stale|locked|invalid|unchanged#action-levels`.
- When a warning applies, the always-ask text hasn't been accepted, or a fresh sign-in
  is needed, a form post redirects to `/account/action-levels/review`. That page shows
  the warnings, the always-ask checkbox, the second confirmation and the sign-in-again
  prompt.
- A JSON client gets `403 { "error": "warning_confirmation_required" | "acknowledgement_required" | "fresh_sign_in_required", "warnings" }`,
  or `409 { "result": "stale" }`.

The warnings (§10) are `always_ask` (shipped 101 → 100 or lower), `big_drop` (20 or
more below shipped) and `sensitive` (the `secret` or `destructive` flag, set lower than
shipped). The web edits only actions this site's matrix knows. Locked actions are
shown as locked with no form.

## Audit

Every accepted change to an entry writes a row to `action_level_events`. The row holds
the account, the person, the new revision, the kind (`override`, `mcp_label` or
`tutorial`), the subject (action id, `server/tool` or `tutorial`), the old and new
value (`null` means none or removed), `web` or `desktop`, the device id, whether a
fresh sign-in was used, and the time. The person's data export
(`/api/v1/account/export`) includes the document and this history. Deleting the
account deletes both.

## Updating the matrix this server knows

`src/lib/action-matrix.gen.ts` is generated from `action-matrix-v2.toml`:

```sh
python3 scripts/gen-action-matrix.py path/to/action-matrix-v2.toml
```

The generator refuses a locked action whose level isn't 101, and a `[overrides].locked`
list that doesn't match the actions marked `locked = true`.
