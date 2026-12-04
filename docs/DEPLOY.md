# Deploying Tamma Desktop Web

Target: **Cloudflare Workers + D1 + Workers Static Assets**, on a fresh
Cloudflare account. The repo has no `account_id`, zone, route or secret in it.
Wrangler picks the account from `wrangler login` (or `CLOUDFLARE_ACCOUNT_ID` +
`CLOUDFLARE_API_TOKEN` in CI).

Tamma Desktop is a **separate product** from Tamma SaaS. Use a separate
Cloudflare Worker, D1 database, OAuth apps and Stripe products. Never reuse
SaaS credentials here.

## 1. One-time setup

```sh
pnpm install
pnpm wrangler login

# Create the D1 database, then paste the printed database_id into
# wrangler.jsonc → d1_databases[0].database_id (an id is not a secret).
pnpm wrangler d1 create tamma-desktop-web

# Apply migrations
pnpm db:migrate:remote
```

## 2. Secrets

Set each one with `pnpm wrangler secret put <NAME>` (you'll be prompted for the value).

| Secret | Required | What it is |
| --- | --- | --- |
| `SEAT_SIGNING_KEYS_JSON` | yes | Ed25519 seat-JWT keyring (format below). |
| `SESSION_SECRET` | yes | ≥32 random chars. HMAC pepper for session ids (`openssl rand -base64 48`). |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | for GitHub sign-in | GitHub OAuth App. Callback: `https://<origin>/auth/github/callback`. GitHub forbids secret names starting with `GITHUB_`, so store them in the `production` environment as `GH_OAUTH_CLIENT_ID` / `GH_OAUTH_CLIENT_SECRET`; the deploy maps them. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | for Google sign-in | Google OAuth client (Web). Redirect URI: `https://<origin>/auth/google/callback`. Scopes: `openid email profile`. |
| `RESEND_API_KEY` | for email sign-in | Resend API key. Without it, production hides email sign-in and the endpoint returns 503. |
| `STRIPE_SECRET_KEY` | for billing | Stripe secret key (`sk_live_…` / `sk_test_…`) for the **Desktop** Stripe account/products. |
| `STRIPE_WEBHOOK_SECRET` | for billing | Signing secret of the webhook endpoint (`whsec_…`). |
| `STRIPE_PRICE_PRO` | for billing | Recurring Price id for **Tamma AI Pro**. |
| `STRIPE_PRICE_TEAM` | for billing | Recurring Price id for **Tamma AI Team**. |
| `TAMMA_BRAIN_URL` | optional | Base URL of tamma-brain (returned to desktops as `brain_url`, used for device revocations and `/admin` Brainalytics). |
| `TAMMA_BRAIN_ADMIN_TOKEN` | optional | tamma-brain admin bearer, used for device tombstoning and `/admin` Brainalytics endpoints. |
| `ADMIN_EMAILS` | optional | Comma-separated allowlist of admin emails for the `/admin` Brainalytics console. Fail-closed when unset or empty. |

Plain (non-secret) vars live in `wrangler.jsonc → vars`: `ENVIRONMENT`,
`SEAT_ISSUER` (default `tamma-desktop-id`), `SEAT_JWT_TTL_SECONDS` (60–3600,
default 900), `EMAIL_FROM`, `DOWNLOAD_BASE_URL`, `TAMMA_SAAS_URL` and
optionally `PUBLIC_ORIGIN`. Set `PUBLIC_ORIGIN` once a custom domain is
attached. OAuth callbacks and device `verification_uri` are built from it.

### Sign-in service (OpenID Connect, no GitHub needed)

Sign-in without GitHub comes from an OpenAuth sign-in service, for example
Hamza Labs Auth or the Al Ummah auth service. That service offers email
codes, passwords and passkeys. Everything is config, so it can be its own
deployment, a tenant of a shared one, or a shared host. No host is written
in the code. The new sign-in stays off, and the login page shows only
today's methods, until `OIDC_ISSUER` and `OIDC_CLIENT_ID` are set.

Tamma is two clients at the service:

| Client | Kind | Flows |
| --- | --- | --- |
| this site (`OIDC_CLIENT_ID`) | confidential when `OIDC_CLIENT_SECRET` is set, else public | authorization code + PKCE S256; the secret goes by HTTP Basic |
| Tamma Desktop (`OIDC_DESKTOP_CLIENT_ID`) | public | device code (RFC 8628) first; loopback `127.0.0.1` only when `OIDC_DESKTOP_LOOPBACK=on` |

| Setting | Kind | What it is |
| --- | --- | --- |
| `OIDC_ISSUER` | var | The issuer URL: https, no trailing slash, exactly the token's `iss` (e.g. `https://auth.example.com`). |
| `OIDC_CLIENT_ID` | var | This site's client id. It must equal `aud` on its tokens. |
| `OIDC_CLIENT_SECRET` | **secret** | This site's client secret. Store it as `OIDC_CLIENT_SECRET` in the target GitHub Environment for the deploy to sync. |
| `OIDC_DISPLAY_NAME` | var | Button text, e.g. `Hamza Labs` ("Continue with …"). Optional. |
| `OIDC_THEME` | var | The service's per-client theme id, sent as `theme` on authorize. Optional. |
| `OIDC_DESKTOP_CLIENT_ID` | var | Tamma Desktop's public client id. Unset = Desktop keeps the portal device flow. |
| `OIDC_DESKTOP_LOOPBACK` | var | `on` lets Desktop use the loopback redirect. Off by default. |
| `OIDC_EVENTS_CLIENT_ID` | var | The client the service's account events are addressed to (`aud`). Optional; defaults to `OIDC_CLIENT_ID`. |

Register at the service:

- **web:** redirect URI `https://<origin>/auth/oidc/callback`, exactly;
  grant `authorization_code`.
- **Desktop:** grants `device_code` and `refresh_token`; no secret. The
  loopback redirect is needed only if `OIDC_DESKTOP_LOOPBACK=on`.

How it works:

- Endpoints come from `<issuer>/.well-known/openid-configuration`. The
  document must name the same issuer, and every endpoint must be https on the
  issuer's host. Otherwise sign-in fails closed.
- Access tokens are ES256, checked against the JWKS: `iss`, `aud` equal to
  the right client id, `exp` with 60 s leeway, and `type: "user"` with
  `mode: "access"`.
- An unknown `kid` re-reads the JWKS, at most every 30 s. If the JWKS can't
  be fetched, sign-in fails closed.
- Accounts key on the pair (issuer, `properties.id`), never `sub`, because
  `sub` changes when the email or roles do. The issuer is part of the key, so
  stage, QA and production issuers can coexist. Changing `OIDC_ISSUER` makes
  new identities rather than reusing the old ones.
- **This site** keeps its own session. It stores none of the service's tokens.
- **Desktop** signs in at the service itself and keeps the service's refresh
  token in the OS keychain only. It sends the short-lived access token to
  `POST /api/v1/device/oidc/exchange`, where each token is used once (`jti`).
  It gets back a Tamma seat and device refresh token, exactly like the portal
  device flow. Desktop reads `GET /api/v1/sign-in/config` to learn the issuer
  and its client id.
- Seats are unchanged: the service only proves who the person is, and this
  site still issues its own session and Brain seat JWTs.
- A fresh sign-in (action levels) sends `prompt=login&max_age=0` and trusts the token's `auth_time`.
- Requests to the service refuse redirects, and its discovery document and
  JWKS are capped at 64 KiB. A failed JWKS read is retried at most every 30 s.

#### Suspension and sign-out at the service (migration 0007)

The service pushes what happens to a person's account. Tamma ends their
access at once; refusing refresh is the fallback.

- `POST /auth/oidc/events` receives the service's account events (RFC 8935
  push of RFC 8417 Security Event Tokens, `application/secevent+jwt`).
  - `account-disabled` and `account-purged`: every web session and Desktop
    device of the linked person ends now, and their device refresh tokens are
    cleared. tamma-brain revokes the devices. Only `account-purged` also
    erases the Brain seat (like account deletion); a suspension keeps the
    person's Brain data. If the Brain is down, the work waits in
    `erasure_jobs` and the hourly cron retries it: only the device revokes
    that failed, and a seat erase only for a purge.
    The identity is marked disabled: signing in with any of the person's
    methods (GitHub and email links too), the Desktop exchange and device
    refresh are refused, existing sessions stop working, and the disabled
    identity can't be removed, until `account-enabled`.
  - The identity change and the revocation are one D1 batch, so a failure
    applies neither and the service's retry applies both.
  - `account-enabled` lifts that block. Revoked devices stay revoked; Desktop
    enrolls again with a new device id.
  - `verification` and `account-export-requested` need nothing here.
  - The service's `seq` orders events per person; an older one is ignored.
  - Answers: `202` applied or ignored (also for someone with no account here,
    so the answer never says who has one); `400 {err, description}` refused for
    good (bad signature, issuer, audience, type, unknown event, replayed
    `jti`); `503` try again.
- `POST /auth/oidc/backchannel-logout` takes an OIDC Back-Channel Logout 1.0
  `logout_token` (form post). It must carry the back-channel-logout event and
  no `nonce`; `aud` is this site's or Desktop's client id. It ends sessions
  and devices the same way and revokes the devices at tamma-brain, but keeps
  the Brain seat and doesn't block the next sign-in. `200` done, `400`
  refused.
- Both check the ES256 signature against the service's JWKS, `iss`, `aud`
  and `iat`, and use each `jti` once. An access token passes neither, and
  neither passes as an access token. Both are `404` until `OIDC_ISSUER` is set.
  A token signed with a key that isn't in a JWKS read just now is refused
  (`400`); while the JWKS was read too recently to read again it is `503`.
- Migration 0007 also limits each account to one GitHub, one Google and one
  identity per sign-in service, in the database. An account that already held
  two GitHub or Google identities (accounts used to be joined by email) keeps
  them: the extra rows are marked `legacy_extra` and left out of the limit.

Register at the service (the owner does this):

- **Account events:** a confidential machine client with the scope
  `account-events:receive` and metadata
  `{"events": {"uri": "https://<origin>/auth/oidc/events", "types": ["account-disabled", "account-enabled", "account-purged", "verification"]}}`.
  If it isn't the web client, set `OIDC_EVENTS_CLIENT_ID` to its id. If the
  service keeps an approved-URI list for events, add the URI there.
- **Back-channel logout:** when the service supports it, register
  `https://<origin>/auth/oidc/backchannel-logout` as the web client's
  back-channel logout URI.

### Login methods and linking

An account has one or more login methods: GitHub, the sign-in service, Google
or an email link (`login_methods`, migration 0005). Accounts are never matched
or merged by email:

- A new identity creates a new account.
- If its email already belongs to an account, the sign-in is refused, and the
  person is told to sign in as before and link it.
- Linking ("Connect …" on `/account`) needs the signed-in person to verify the
  new method in the same browser.
- Removing a method needs a fresh sign-in, and the last method always stays.

### Seat signing keys

```sh
# New keyring with one active key. Output goes straight to Wrangler, never to disk.
node scripts/gen-seat-key.mjs seat-2026-11 | pnpm wrangler secret put SEAT_SIGNING_KEYS_JSON
```

Format:

```json
{
  "active_kid": "seat-2026-11",
  "keys": [
    { "kid": "seat-2026-11", "public_key_b64url": "<32B>", "private_key_b64url": "<32B seed>" },
    { "kid": "seat-2026-05", "public_key_b64url": "<32B>" }
  ]
}
```

- `kid` must satisfy tamma-brain `is_valid_id` (`[A-Za-z0-9._:-]{1,128}`).
- Only `active_kid` needs a private key. Other entries are **grace keys**:
  they're published for verification only, so tokens signed before a
  rotation keep verifying until they expire.

**Rotation:** generate a new entry (`--rotate`), add it to tamma-brain's
`TAMMA_BRAIN_SEAT_PUBKEYS` first, then set it as `active_kid`. Keep the old
entry without its private key. Remove it after `SEAT_JWT_TTL_SECONDS` has
passed.

### Wiring tamma-brain

`GET https://<origin>/.well-known/tamma-seat-keys.json` returns the issuer,
the audience, the public keys, and a ready-to-paste
`tamma_brain_seat_pubkeys` string:

```sh
TAMMA_BRAIN_SEAT_ISSUER=tamma-desktop-id
TAMMA_BRAIN_SEAT_AUDIENCE=tamma-brain
TAMMA_BRAIN_SEAT_PUBKEYS=<value of tamma_brain_seat_pubkeys>
```

Every seat JWT carries `cnf.jkt`, so tamma-brain's default
`TAMMA_BRAIN_DEVICE_BOOTSTRAP=cnf` works as is: the first device registered
for a seat must hold the key that was approved in the browser.

## 3. Stripe

1. Create two recurring Prices (Tamma AI Pro, Tamma AI Team) on the Desktop Stripe account.
2. Add a webhook endpoint `https://<origin>/api/v1/billing/stripe/webhook` with events
   `checkout.session.completed`, `customer.subscription.created`,
   `customer.subscription.updated`, `customer.subscription.deleted`,
   `invoice.payment_failed`.
3. Turn on the Customer Portal (Billing → Customer portal).

Entitlement rules (stored D1 billing columns vs. effective minted JWT claims):
- `active`, `trialing` and `past_due` keep the paid tier in D1 (`accounts.seat_tier` = `pro` / `team`, `accounts.tamma_ai_enabled = 1`).
- `canceled`, `unpaid` and `incomplete*` set the stored D1 billing columns to `accounts.seat_tier = 'free'` and `accounts.tamma_ai_enabled = 0`.
- Effective minted JWT claims are resolved live on device sign-in and refresh: paid accounts use their stored `seat_tier` and `tamma_ai_enabled` flag; `free` accounts mint `seat_tier: "free"` with `tamma_ai_enabled: true` for Tamma AI Lite, or `seat_tier: "pro"` with `tamma_ai_enabled: true` while `BETA_PROGRAM=on` (including after subscription cancellation or non-payment); test seats always follow `test_seats.plan` (`free` → `free` + `true`, `paid` → `pro` + `true`).
- `invoice.payment_failed` marks the account `past_due` while Stripe is still
  retrying. It downgrades when `next_payment_attempt` is null (final failure).

## 4. Deploy

The **Deploy Cloudflare Worker & D1** workflow uses the selected GitHub
Environment's variables and secrets. Pushes to `main` and `v*` tags deploy
to `production`, which is also available by manual dispatch. The production
Worker and D1 database are both named `tamma-desktop-web`. The default
production domain is `desktop.tamma.dev`.

The workflow resolves or creates the target D1 database and generates a
temporary Wrangler config for migrations, deployment, and secret sync.
The tracked `wrangler.jsonc` stays available for local use. Non-empty OIDC
variables from the GitHub Environment are copied into the generated config.

### QA

Manually run the deploy workflow with `environment: qa`. This selects the
GitHub Environment `qa`, the Worker `tamma-desktop-web-qa`, and the D1
database `tamma-desktop-web-qa`. The default domain is `desktop.qa.tamma.dev`
and the default public origin is `https://desktop.qa.tamma.dev`. Both public
deployments use `ENVIRONMENT=production` to enable production runtime safeguards.

Configure these variables in the GitHub Environment `qa`.

| Variable | QA setting |
| --- | --- |
| `OIDC_ISSUER` and `OIDC_CLIENT_ID` | Required for OIDC sign-in. Use the QA issuer and its web client. |
| `OIDC_DESKTOP_CLIENT_ID` | Required for Desktop sign-in directly through the QA issuer. |
| `OIDC_DISPLAY_NAME` and `OIDC_THEME` | Optional sign-in button label and issuer theme. |
| `OIDC_DESKTOP_LOOPBACK` | Optional. Set to `on` if the QA Desktop client has a loopback redirect. |
| `OIDC_EVENTS_CLIENT_ID` | Optional when events use the web client as their audience. Defaults to `OIDC_CLIENT_ID`. |
| `CUSTOM_DOMAIN` and `PUBLIC_ORIGIN` | Optional overrides. Both hostnames must be under `qa.tamma.dev`, a namespace reserved for QA. |

Configure these secrets in the GitHub Environment `qa`.

| Secret | QA setting |
| --- | --- |
| `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` | Required to deploy the QA Worker and domain and to create and migrate its D1 database. |
| `SESSION_SECRET` | Required. Generate a separate QA session secret of at least 32 characters. |
| `SEAT_SIGNING_KEYS_JSON` | Required. Generate a separate QA keyring using the format above. |
| `OIDC_CLIENT_SECRET` | Required for the confidential QA web client. |
| `ADMIN_EMAILS` | Optional QA admin allowlist. The workflow syncs it with the other Worker secrets. |

QA can also use dedicated OAuth and email credentials from the secrets table
above to exercise those login methods. The QA workflow omits all Stripe and
tamma-brain secrets and skips the Brain erase smoke check.

QA seats are signed with the separate QA key in `SEAT_SIGNING_KEYS_JSON`.
The production `tamma-brain` gateway rejects those seats. Use QA to test
sign-in, account linking, back-channel logout and SET events with a
supporting issuer, and device linking. Tamma AI runs are outside QA's coverage.

### Deploy locally with Wrangler

```sh
pnpm typecheck && pnpm test
pnpm wrangler deploy
```

An hourly Cron Trigger (`17 * * * *`) deletes expired sessions, OAuth
states, magic links and device requests.

## 5. Recommended Cloudflare rules

Add WAF rate-limiting rules (per IP) for `POST /api/v1/device/start`,
`POST /auth/magic-link/start`, `POST /api/v1/token/refresh`,
`POST /api/v1/device/oidc/exchange`, `POST /auth/oidc/events` and
`POST /auth/oidc/backchannel-logout`. The app
already throttles device polling (`slow_down`) and magic links per email
(5 per 15 min). IP-level limits are best done at the edge.

## Local development

```sh
cp .dev.vars.example .dev.vars   # fill SEAT_SIGNING_KEYS_JSON + SESSION_SECRET
pnpm db:migrate:local
pnpm dev                          # http://localhost:8787
```

With `ENVIRONMENT=development` and no `RESEND_API_KEY`, magic links are
printed to the Wrangler console. That only happens in development, never in
production.

## Account deletion and privacy requests

- Users export and delete their own data on `/account` ("Your data"). Deletion is immediate in D1. Off-site work (tamma-brain device revoke and `POST /v1/seats/erase`, Stripe customer delete) is queued in `erasure_jobs` (opaque ids only) and retried by the hourly cron. It needs `TAMMA_BRAIN_URL` + `TAMMA_BRAIN_ADMIN_TOKEN` and `STRIPE_SECRET_KEY`.
- An erase counts as done only when tamma-brain's reply has `"logged": true`. Only the tamma-brain router adds it, after writing the erasure log that is replayed after a backup restore. So `TAMMA_BRAIN_URL` must reach the router with its route on (`https://brain.tamma.dev`). A reply straight from the gateway leaves the job pending.
- Each production deploy runs the synthetic seat erase check and warns unless the reply is `logged: true`. Once tamma-brain's router goes live, manually dispatch production with `brain_erase_check` ticked to verify `TAMMA_BRAIN_URL`. The strict check fails the workflow after deployment if the erase fails.
- A seat erase finishes only once tamma-brain's router is live: tamma-brain#23 deployed, its `ERASURE_LOG` KV namespace created, and the `brain.tamma.dev/*` route on. Until then, jobs keep retrying and log `ERASURE.JOB.STUCK` after about 7 days, then retry daily. Search the Worker logs for `ERASURE.JOB.STUCK`.
- Migration `0002_erasure_jobs.sql` is applied by the deploy workflow before the Worker is deployed.
- Requests that arrive by email: after verifying the person, an admin (in `ADMIN_EMAILS`) calls `POST /api/v1/admin/privacy/export` `{email}` or `POST /api/v1/admin/privacy/delete` `{email, confirm_email}`. Both need an admin session and the CSRF token. Run them from the browser console while signed in on `/admin` (the token is the page's hidden `csrf_token` field):

  ```js
  const csrf = document.querySelector('input[name="csrf_token"]').value;
  const call = (path, body) => fetch(path, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrf }, body: JSON.stringify(body) });
  // Export: save the JSON and send it to the person.
  await (await call("/api/v1/admin/privacy/export", { email: "person@example.com" })).json();
  // Delete: the email is typed twice on purpose. Admins cannot delete their own account here.
  await (await call("/api/v1/admin/privacy/delete", { email: "person@example.com", confirm_email: "person@example.com" })).json();
  ```
- Corrections (GDPR Art. 16) have no endpoint. Fix the row with `wrangler d1 execute` and record it in the request register.
- The Stripe webhook deletes a customer when a checkout finishes for an account that no longer exists. It only acts on sessions this app created (`client_reference_id` equal to `metadata.account_id`, `metadata.plan` `pro` or `team`, `mode=subscription`), but keep this Stripe account dedicated to Tamma Desktop anyway.

## Action levels

- Migration `0003_action_levels.sql` adds the per-account action-levels document, its audit events, the Desktop confirmation requests and the used device-proof ids. Migration `0004_session_fresh_auth.sql` adds a nullable `sessions.fresh_auth_at` (when the person last proved they are present; used for fresh sign-in). The deploy workflow applies both before the Worker is deployed. They only add tables and a nullable column, so the Worker before this change keeps working against the migrated database. Existing sessions start as not fresh.
- Migration `0006_test_seats.sql` adds the test-seat tables (`test_seats`, `test_seat_enrollment_codes`, `test_seat_events`). It changes no existing table, so the Worker before it keeps working. Deploy tamma-brain first, so it knows the `test_seat` claim before the first test seat token exists. See [TEST-SEATS.md](TEST-SEATS.md).
- Optional: limit `POST /api/v1/test-seats/enroll` per client IP with a Workers rate-limiting binding named `TEST_SEAT_ENROLL_LIMITER`. Add to `wrangler.jsonc`: `"ratelimits": [{ "name": "TEST_SEAT_ENROLL_LIMITER", "namespace_id": "<unused id in your account>", "simple": { "limit": 10, "period": 60 } }]`. Without it, a miss still writes nothing.
- Fresh sign-in with Google fetches Google's signing keys from `https://www.googleapis.com/oauth2/v3/certs` on each Google sign-in.
- No new secrets or settings. The contract for Tamma Desktop is [ACTION-LEVELS.md](ACTION-LEVELS.md).
- When the action matrix changes, regenerate `src/lib/action-matrix.gen.ts` with `scripts/gen-action-matrix.py` (see ACTION-LEVELS.md) and deploy.

