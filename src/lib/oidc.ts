/**
 * OpenID Connect sign-in service (an OpenAuth issuer such as Hamza Labs Auth
 * or the Al Ummah auth service). Everything comes from config, so the
 * service can be its own deployment, a tenant of a shared one, or a shared
 * host; no host is written here.
 *
 * Two clients at the service:
 * - This site: authorization code + PKCE S256. A confidential client when
 *   `OIDC_CLIENT_SECRET` is set (HTTP Basic at the token endpoint), a public
 *   one otherwise.
 * - Tamma Desktop (`OIDC_DESKTOP_CLIENT_ID`): a public client that signs in
 *   with the device code flow and exchanges its access token here for a
 *   Tamma seat (`POST /api/v1/device/oidc/exchange`).
 *
 * Endpoints come from `<issuer>/.well-known/openid-configuration`. The
 * document must name the same issuer, and every endpoint must be on the
 * issuer's origin; otherwise sign-in fails closed.
 *
 * The site only needs to know *who* signed in. It keeps its own session and
 * Desktop device tokens, so it never stores the service's tokens: the access
 * token is verified and dropped, and the refresh token is never kept.
 */
import type { Ctx } from "../context";
import type { Env } from "../env";
import { FRESH_SIGN_IN_WINDOW_MS } from "./action-levels";
import { normalizeEmail } from "./validate";
import { OidcVerifier, readJsonCapped } from "./oidc-jwt";

export interface OidcConfig {
  issuer: string;
  clientId: string;
  /** Set: confidential client (HTTP Basic at the token endpoint). Never logged. */
  clientSecret: string | null;
  displayName: string;
  /** The service's per-client theme id, sent as `theme` on authorize. */
  theme: string | null;
  /** Tamma Desktop's public client id; null = Desktop uses the portal device flow only. */
  desktopClientId: string | null;
  /** Desktop may use the loopback redirect (127.0.0.1) as well as the device code flow. */
  desktopLoopback: boolean;
  /** The audience of the service's account events (`/auth/oidc/events`). */
  eventsClientId: string;
}

const DEFAULT_DISPLAY_NAME = "your Tamma ID";
const MAX_CLIENT_ID = 255;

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

function clientIdOf(raw: string | undefined): string | null {
  const v = raw?.trim();
  if (!v || v.length > MAX_CLIENT_ID) return null;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return null;
  }
  return v;
}

export function oidcConfig(env: Env): OidcConfig | null {
  const issuer = normalizeIssuer(env.OIDC_ISSUER);
  const clientId = clientIdOf(env.OIDC_CLIENT_ID);
  if (!issuer || !clientId) return null;
  const name = env.OIDC_DISPLAY_NAME?.trim();
  const theme = env.OIDC_THEME?.trim();
  const secret = env.OIDC_CLIENT_SECRET;
  return {
    issuer,
    clientId,
    clientSecret: secret && secret.length > 0 ? secret : null,
    displayName: name && name.length <= 60 ? name : DEFAULT_DISPLAY_NAME,
    theme: theme && theme.length <= 128 ? theme : null,
    desktopClientId: clientIdOf(env.OIDC_DESKTOP_CLIENT_ID),
    desktopLoopback: env.OIDC_DESKTOP_LOOPBACK === "on",
    eventsClientId: clientIdOf(env.OIDC_EVENTS_CLIENT_ID) ?? clientId,
  };
}

// --- discovery ----------------------------------------------------------------

export interface OidcEndpoints {
  authorization: string;
  token: string;
  jwks: string;
  deviceAuthorization: string | null;
}

const DISCOVERY_MAX_AGE_MS = 60 * 60 * 1000;
const DISCOVERY_RETRY_MS = 30_000;

export class OidcDiscoveryError extends Error {
  /** Closed code, safe to log. */
  constructor(readonly code: "discovery_unavailable" | "discovery_mismatch") {
    super(code);
  }
}

interface DiscoveryEntry {
  endpoints: OidcEndpoints | null;
  at: number;
}

const discovery = new Map<string, DiscoveryEntry>();

function sameOriginEndpoint(issuer: string, v: unknown): string | null {
  if (typeof v !== "string" || v.length > 2048) return null;
  try {
    const u = new URL(v);
    if (u.protocol !== "https:" || u.origin !== new URL(issuer).origin || u.username || u.password || u.hash) return null;
    return u.toString();
  } catch {
    return null;
  }
}

/** The issuer's endpoints from its discovery document (cached; a failure is retried after 30 s). */
export async function discover(issuer: string, fetchImpl: typeof fetch, nowMs: number): Promise<OidcEndpoints> {
  const cached = discovery.get(issuer);
  if (cached) {
    if (cached.endpoints && nowMs - cached.at < DISCOVERY_MAX_AGE_MS) return cached.endpoints;
    if (!cached.endpoints && nowMs - cached.at < DISCOVERY_RETRY_MS) throw new OidcDiscoveryError("discovery_unavailable");
  }
  let doc: Record<string, unknown>;
  try {
    const res = await fetchImpl(`${issuer}/.well-known/openid-configuration`, {
      headers: { Accept: "application/json" },
      // Use manual redirects for Workers so the status check can reject them.
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error("status");
    const body: unknown = await readJsonCapped(res);
    if (body === null || typeof body !== "object" || Array.isArray(body)) throw new Error("shape");
    doc = body as Record<string, unknown>;
  } catch {
    // Keep a good copy if we have one; otherwise fail closed for a short while.
    if (cached?.endpoints) return cached.endpoints;
    discovery.set(issuer, { endpoints: null, at: nowMs });
    throw new OidcDiscoveryError("discovery_unavailable");
  }
  const authorization = sameOriginEndpoint(issuer, doc.authorization_endpoint);
  const token = sameOriginEndpoint(issuer, doc.token_endpoint);
  const jwks = sameOriginEndpoint(issuer, doc.jwks_uri);
  if (doc.issuer !== issuer || !authorization || !token || !jwks) {
    discovery.set(issuer, { endpoints: null, at: nowMs });
    throw new OidcDiscoveryError("discovery_mismatch");
  }
  const endpoints: OidcEndpoints = {
    authorization,
    token,
    jwks,
    deviceAuthorization: sameOriginEndpoint(issuer, doc.device_authorization_endpoint),
  };
  discovery.set(issuer, { endpoints, at: nowMs });
  return endpoints;
}

// One verifier per (issuer, audience) per isolate, so the JWKS cache and the
// unknown-kid re-fetch limit are shared across requests.
const verifiers = new Map<string, OidcVerifier>();

export function verifierFor(issuer: string, audience: string, jwksUri: string): OidcVerifier {
  const key = `${issuer}\u0000${audience}\u0000${jwksUri}`;
  let v = verifiers.get(key);
  if (!v) {
    v = new OidcVerifier(issuer, audience, jwksUri);
    verifiers.set(key, v);
  }
  return v;
}

/** Test hook: forget cached discovery documents and JWKS. */
export function resetOidcVerifiers(): void {
  verifiers.clear();
  discovery.clear();
}

// --- sign-in on this site -----------------------------------------------------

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

/** RFC 6749 §2.3.1: id and secret are form-encoded, then Basic-encoded. */
export function basicAuth(id: string, secret: string): string {
  const enc = (s: string) => encodeURIComponent(s).replaceAll("%20", "+");
  const raw = new TextEncoder().encode(`${enc(id)}:${enc(secret)}`);
  let bin = "";
  for (const b of raw) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

/** The authorize URL for this site's client. */
export async function authorizeUrl(
  c: Ctx,
  cfg: OidcConfig,
  params: { redirectUri: string; state: string; challenge: string; reauth: boolean },
): Promise<string> {
  const ep = await discover(cfg.issuer, c.var.deps.fetch, c.var.deps.now());
  const url = new URL(ep.authorization);
  const q = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: params.redirectUri,
    response_type: "code",
    state: params.state,
    code_challenge: params.challenge,
    code_challenge_method: "S256",
    // A fresh sign-in (`reauth=1`) skips the service's single sign-on and
    // asks the person to sign in again; `auth_time` then proves it.
    ...(params.reauth ? { prompt: "login", max_age: "0" } : {}),
    ...(cfg.theme ? { theme: cfg.theme } : {}),
  });
  for (const [k, v] of q) url.searchParams.set(k, v);
  return url.toString();
}

/** Exchange the code (PKCE, plus the client secret when confidential), verify the access token, and return who signed in. */
export async function oidcProfile(c: Ctx, code: string, verifier: string, redirectUri: string): Promise<OidcProfile> {
  const cfg = oidcConfig(c.env);
  if (!cfg) throw new OidcExchangeError("token_http");
  const f = c.var.deps.fetch;
  const ep = await discover(cfg.issuer, f, c.var.deps.now());
  const headers: Record<string, string> = { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" };
  if (cfg.clientSecret) headers.Authorization = basicAuth(cfg.clientId, cfg.clientSecret);
  const res = await f(ep.token, {
    method: "POST",
    headers,
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: cfg.clientId,
      code_verifier: verifier,
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new OidcExchangeError("token_http");
  const body = (await readJsonCapped(res).catch(() => null)) as { access_token?: unknown } | null;
  if (!body || typeof body.access_token !== "string") throw new OidcExchangeError("token_body");
  // The refresh token in `body` is deliberately not read or kept.
  const now = c.var.deps.now();
  const identity = await verifierFor(cfg.issuer, cfg.clientId, ep.jwks).verify(body.access_token, f, now);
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
