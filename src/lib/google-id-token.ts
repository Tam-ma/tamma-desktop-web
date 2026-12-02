/**
 * Google OIDC id_token check, used only to decide whether a Google sign-in is
 * a *fresh* sign-in (action levels, owner answer v2-9).
 *
 * The token comes straight from Google's token endpoint over TLS, but we
 * still verify it fully before trusting `auth_time`: RS256 signature against
 * Google's published keys, `iss`, `aud` (our client id), `sub` (the account
 * the userinfo call returned) and `exp`. Any failure means "not fresh"; it
 * never blocks the sign-in itself.
 */
import { b64urlDecode } from "./crypto";

export const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);
const CLOCK_SKEW_MS = 60_000;

interface Jwk {
  kid?: string;
  kty?: string;
  alg?: string;
  n?: string;
  e?: string;
}

function decodeJson(segment: string): Record<string, unknown> | null {
  const bytes = b64urlDecode(segment);
  if (!bytes) return null;
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * Returns the time (ms) Google says the person last actively signed in, if
 * the id_token is valid for this client and subject and that time is within
 * `windowMs` of now. Otherwise null.
 */
export async function googleFreshAuthAt(opts: {
  idToken: unknown;
  clientId: string;
  sub: string;
  nowMs: number;
  windowMs: number;
  fetch: typeof fetch;
}): Promise<number | null> {
  const { idToken, nowMs } = opts;
  if (typeof idToken !== "string" || idToken.length > 8192) return null;
  const parts = idToken.split(".");
  if (parts.length !== 3) return null;
  const [h, p, sig] = parts as [string, string, string];
  const header = decodeJson(h);
  const claims = decodeJson(p);
  const signature = b64urlDecode(sig);
  if (!header || !claims || !signature) return null;
  if (header.alg !== "RS256" || typeof header.kid !== "string") return null;

  // Claims first (cheap), then the signature.
  if (typeof claims.iss !== "string" || !GOOGLE_ISSUERS.has(claims.iss)) return null;
  if (claims.aud !== opts.clientId) return null;
  if (claims.sub !== opts.sub) return null;
  if (typeof claims.exp !== "number" || claims.exp * 1000 + CLOCK_SKEW_MS <= nowMs) return null;
  if (typeof claims.auth_time !== "number" || !Number.isFinite(claims.auth_time)) return null;
  const authAt = claims.auth_time * 1000;
  if (authAt > nowMs + CLOCK_SKEW_MS || nowMs - authAt > opts.windowMs) return null;

  let keys: Jwk[];
  try {
    const res = await opts.fetch(GOOGLE_JWKS_URL, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5000) });
    if (!res.ok) return null;
    const body = (await res.json()) as { keys?: unknown };
    if (!Array.isArray(body.keys)) return null;
    keys = body.keys as Jwk[];
  } catch {
    return null;
  }
  const jwk = keys.find((k) => k && k.kid === header.kid && k.kty === "RSA");
  if (!jwk || typeof jwk.n !== "string" || typeof jwk.e !== "string") return null;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, new TextEncoder().encode(`${h}.${p}`));
    return ok ? Math.min(authAt, nowMs) : null;
  } catch {
    return null;
  }
}
