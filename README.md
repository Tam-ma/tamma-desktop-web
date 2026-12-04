# Tamma Desktop Web

The standalone website, account portal, identity service and Stripe billing
service for **Tamma Desktop**. It also issues the EdDSA Seat JWTs that
tamma-brain verifies.

> Tamma Desktop and Tamma SaaS are **separate products**. This service shares
> no users, database or Stripe products with Tamma SaaS.

**Stack:** TypeScript · [Hono](https://hono.dev) on Cloudflare Workers · D1 (SQLite) ·
Workers Static Assets · Web Crypto only (Ed25519, HMAC-SHA256, SHA-256) ·
server-rendered Hono JSX with ~40 lines of optional client JS.

## Features

- **Sign-in:** an OpenID Connect sign-in service (public client, PKCE S256, ES256 access tokens checked against its JWKS), GitHub OAuth and Google OIDC (all with PKCE and a state cookie bound to a server-side record), or an email magic link (single use, 15 min, sent through Resend).
- **Accounts:** an account has one or more linked login methods. Identity never depends on a GitHub id, and accounts are never merged by email (docs/DEPLOY.md, "Login methods and linking").
- **RFC 8628 device flow:** links Tamma Desktop to an account, binding each device to its key with `cnf.jkt` → [docs/WIRE-CONTRACT.md](docs/WIRE-CONTRACT.md).
- **Seat JWT issuer:** Ed25519 tokens whose format is pinned to `tamma-brain-core/src/auth.rs`. Public keys at `/.well-known/tamma-seat-keys.json`.
- **Refresh tokens:** rotating, bound to the device, with replay detection that revokes the device. Revocations are pushed to tamma-brain.
- **Test seats:** benchmark seats the platform owner makes, with no sign-in method behind them, a one-time enrollment code bound to one device key, and one-click revocation → [docs/TEST-SEATS.md](docs/TEST-SEATS.md).
- **Stripe billing:** Checkout, Billing Portal, and verified, idempotent webhooks that update the account's tier and `tamma_ai_enabled` live.
- **Pages:** `/`, `/pricing`, `/login`, `/device`, `/account` in the Quiet Studio design, with light/dark themes and English/Arabic (RTL). Every page works without JavaScript.

## Development

```sh
pnpm install
pnpm typecheck
pnpm test        # vitest; D1 is emulated with node:sqlite (Node ≥ 22.13)
pnpm build       # wrangler dry-run bundle → dist/
pnpm dev         # local Worker (see docs/DEPLOY.md → Local development)
pnpm scan:secrets
```

Deployment and every secret: [docs/DEPLOY.md](docs/DEPLOY.md).

## Layout

```
migrations/0001_init.sql   D1 schema
src/index.ts               app factory, middleware, cron cleanup
src/routes/                auth · device/token · billing · pages · api (me, well-known)
src/lib/                   crypto · seat (JWT) · session/CSRF · stripe · validate · users · email · brain
src/views/                 Hono JSX pages + EN/AR dictionary
public/                    styles.css · app.js · favicon (Workers Static Assets)
test/                      vitest suites + D1 shim
```
