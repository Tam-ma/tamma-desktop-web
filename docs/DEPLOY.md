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

Sign-in without GitHub comes from an OpenAuth sign-in service, such as the
Al Ummah auth service. That service offers email codes, passwords and
passkeys. This site is a **public client**: authorization code + PKCE S256,
with no client secret. It is configured with plain vars, so the service can
be its own deployment, a tenant of a shared one, or a shared host:

| Var | What it is |
| --- | --- |
| `OIDC_ISSUER` | The service's issuer URL: https, no trailing slash, exactly the token's `iss` (e.g. `https://auth.example.com`). |
| `OIDC_CLIENT_ID` | The client id registered at the service. It must equal the token's `aud`. |
| `OIDC_DISPLAY_NAME` | Button text, e.g. `Al Ummah Now` ("Continue with …"). Optional. |

The button appears only when both `OIDC_ISSUER` and `OIDC_CLIENT_ID` are set.

Register the client at the service with:

- redirect URI `https://<origin>/auth/oidc/callback`, exactly, with grant
  `authorization_code`;
- client metadata `{"pkce":"required"}`, because admin-created clients get a
  secret this site never sends;
- the client id **not** on the service's confidential-clients list.

How it works:

- The site verifies the ES256 access token against `<issuer>/.well-known/jwks.json`.
  It checks `iss`, that `aud` equals the client id, `exp` (60 s leeway), and
  `type: "user"` with `mode: "access"`.
- An unknown `kid` re-reads the JWKS, at most every 30 s. If the JWKS can't
  be fetched, sign-in fails closed.
- Accounts key on the pair (issuer, `properties.id`), never `sub`, because
  `sub` changes when the email or roles do. The issuer is part of the key, so
  stage, QA and production issuers can coexist; changing `OIDC_ISSUER` makes
  new identities rather than reusing the old ones.
- Seats are unchanged: the service only proves who the person is, and this
  site still issues its own session and Brain seat JWTs.
- The site keeps its own session. It stores none of the service's tokens:
  the access token is verified and dropped, and the refresh token is never kept.
- A fresh sign-in (action levels) sends `prompt=login&max_age=0` and trusts the token's `auth_time`.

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

Entitlement rules:
- `active`, `trialing` and `past_due` keep the paid tier.
- `canceled`, `unpaid` and `incomplete*` drop the account to `free` with `tamma_ai_enabled = 0`.
- `invoice.payment_failed` marks the account `past_due` while Stripe is still
  retrying. It downgrades when `next_payment_attempt` is null (final failure).

## 4. Deploy

```sh
pnpm typecheck && pnpm test
pnpm wrangler deploy
```

An hourly Cron Trigger (`17 * * * *`) deletes expired sessions, OAuth
states, magic links and device requests.

## 5. Recommended Cloudflare rules

Add WAF rate-limiting rules (per IP) for `POST /api/v1/device/start`,
`POST /auth/magic-link/start` and `POST /api/v1/token/refresh`. The app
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
- Every deploy erases one synthetic seat and warns unless the reply is `logged: true`. Run the workflow by hand with `brain_erase_check` ticked to make a failure fail the run (it runs after the deploy, so it does not roll the deploy back) (do this once after tamma-brain's router goes live, to prove `TAMMA_BRAIN_URL`).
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
- Fresh sign-in with Google fetches Google's signing keys from `https://www.googleapis.com/oauth2/v3/certs` on each Google sign-in.
- No new secrets or settings. The contract for Tamma Desktop is [ACTION-LEVELS.md](ACTION-LEVELS.md).
- When the action matrix changes, regenerate `src/lib/action-matrix.gen.ts` with `scripts/gen-action-matrix.py` (see ACTION-LEVELS.md) and deploy.

