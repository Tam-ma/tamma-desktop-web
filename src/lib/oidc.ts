/**
 * OpenID Connect sign-in service as a public client (no client secret):
 * authorization code + PKCE S256 against an OpenAuth issuer such as the
 * Al Ummah auth service. Issuer and client id come from config only, so the
 * service can be its own deployment, a tenant of a shared one, or a plain
 * shared host.
 *
 * The site only needs to know *who* signed in. It keeps its own session and
 * Desktop device tokens, so it never stores the service's tokens: the access
 * token is verified and dropped, and the refresh token is never kept (so
 * there is no refresh-token rotation or reuse to handle here).
 */
import type { Ctx } from "../context";
import type { Env } from "../env";
import { FRESH_SIGN_IN_WINDOW_MS } from "./action-levels";
import { normalizeEmail } from "./validate";
import { OidcVerifier } from "./oidc-jwt";

export interface OidcConfig {
  issuer: string;
  clientId: string;
  displayName: string;
}

const DEFAULT_DISPLAY_NAME = "your Tamma ID";

/** A plain https origin plus optional path, no query, fragment, credentials or trailing slash. */
export function normalizeIssuer(raw: string | undefined): string | null {
  if (!raw) return null;
  // Char loop rather than a regex: no ReDoS surface, like src/lib/validate.ts.
  let trimmed = raw.trim();
  while (trimmed.endsWith("/")) trimmed = trimmed.slice(0, -1);
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash) return null;
  return trimmed;
}

export function oidcConfig(env: Env): OidcConfig | null {
  const issuer = normalizeIssuer(env.OIDC_ISSUER);
  const clientId = env.OIDC_CLIENT_ID?.trim();
  if (!issuer || !clientId || clientId.length > 255) return null;
  const name = env.OIDC_DISPLAY_NAME?.trim();
  return { issuer, clientId, displayName: name && name.length <= 60 ? name : DEFAULT_DISPLAY_NAME };
}

// One verifier per (issuer, client id) per isolate, so the JWKS cache and
// the unknown-kid re-fetch limit are shared across requests.
const verifiers = new Map<string, OidcVerifier>();

export function verifierFor(cfg: OidcConfig): OidcVerifier {
  const key = `${cfg.issuer}\u0000${cfg.clientId}`;
  let v = verifiers.get(key);
  if (!v) {
    v = new OidcVerifier(cfg.issuer, cfg.clientId);
    verifiers.set(key, v);
  }
  return v;
}

/** Test hook: forget cached JWKS. */
export function resetOidcVerifiers(): void {
  verifiers.clear();
}

export class OidcExchangeError extends Error {
  constructor(readonly code: "token_http" | "token_body") {
    super(code);
  }
}

export interface OidcProfile {
  providerUserId: string;
  email: string | null;
  displayName: string | null;
  avatarUrl: string | null;
  freshAuthAt: number | null;
}

/** Exchange the code (PKCE, no secret), verify the access token, and return who signed in. */
export async function oidcProfile(c: Ctx, code: string, verifier: string, redirectUri: string): Promise<OidcProfile> {
  const cfg = oidcConfig(c.env);
  if (!cfg) throw new OidcExchangeError("token_http");
  const f = c.var.deps.fetch;
  const res = await f(`${cfg.issuer}/token`, {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: cfg.clientId,
      code_verifier: verifier,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new OidcExchangeError("token_http");
  const body = (await res.json().catch(() => null)) as { access_token?: unknown } | null;
  if (!body || typeof body.access_token !== "string") throw new OidcExchangeError("token_body");
  // The refresh token in `body` is deliberately not read or kept.
  const now = c.var.deps.now();
  const identity = await verifierFor(cfg).verify(body.access_token, f, now);
  return {
    providerUserId: identity.id,
    email: normalizeEmail(identity.email),
    displayName: null,
    avatarUrl: null,
    freshAuthAt: freshAt(identity.authTime, now),
  };
}

/**
 * A sign-in is fresh when the service says the person actually signed in
 * (`auth_time`) within the fresh-sign-in window. Silent single sign-on keeps
 * the old `auth_time`, so it doesn't count; `prompt=login` makes a new one.
 */
export function freshAt(authTimeS: number | null, nowMs: number): number | null {
  if (authTimeS === null) return null;
  const at = authTimeS * 1000;
  if (at > nowMs + 60_000 || nowMs - at > FRESH_SIGN_IN_WINDOW_MS) return null;
  return Math.min(at, nowMs);
}
