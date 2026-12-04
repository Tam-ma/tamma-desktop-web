/**
 * ES256 access-token check for the OpenID Connect sign-in service (an
 * OpenAuth issuer such as the Al Ummah auth service).
 *
 * The token comes straight from the issuer's token endpoint over TLS, and we
 * still verify all of it before trusting it: ES256 signature against the
 * issuer's JWKS, `iss`, `aud` (our client id), `exp` with a small leeway,
 * `type: "user"`, `mode: "access"` and a non-empty `properties.id`.
 *
 * Accounts key on `properties.id`, never `sub`: the service's `sub` is a hash
 * of the whole `properties` object, so it changes when the email or roles do.
 *
 * JWKS: cached per issuer. A token with an unknown `kid` re-reads the JWKS,
 * at most once per `JWKS_REFETCH_MIN_MS`. If the JWKS can't be fetched, the
 * token is refused (fail closed).
 */
import { b64urlDecode, utf8 } from "./crypto";

export const CLOCK_LEEWAY_S = 60;
/** The service's guidance: re-read on an unknown kid at most every 30 seconds. */
export const JWKS_REFETCH_MIN_MS = 30_000;
/** The service publishes a new key an hour before it signs with it; re-read well within that. */
const JWKS_MAX_AGE_MS = 10 * 60 * 1000;
const MAX_TOKEN_CHARS = 16 * 1024;
const MAX_ID_CHARS = 255;

export class OidcTokenError extends Error {
  /** Closed code, safe to log: never a token, email or claim value. */
  constructor(readonly code: "malformed" | "alg" | "jwks_unavailable" | "unknown_kid" | "signature" | "iss" | "aud" | "exp" | "type" | "subject") {
    super(code);
  }
}

interface Jwk {
  kid?: unknown;
  kty?: unknown;
  crv?: unknown;
  x?: unknown;
  y?: unknown;
  use?: unknown;
  alg?: unknown;
}

interface JwksEntry {
  keys: Map<string, CryptoKey>;
  fetchedAt: number;
}

type CryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

/** The identity a verified token proves. */
export interface OidcIdentity {
  /** `properties.id`: stable across email and role changes. The account key. */
  id: string;
  /**
   * `properties.email`. The service has no `email_verified` claim: every way
   * in confirms the address with an emailed code. Null if absent, or if a
   * future `email_verified: false` says otherwise. Never used to find an account.
   */
  email: string | null;
  /** `auth_time` (when the person actually signed in), seconds; null if absent. */
  authTime: number | null;
  /** `jti`, the token's own id; null if absent. */
  jti: string | null;
  /** `exp`, seconds. */
  exp: number;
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

export function jwksUrl(issuer: string): string {
  return `${issuer}/.well-known/jwks.json`;
}

/**
 * Verifies tokens for one issuer and audience (client id). Keep one per isolate so the
 * JWKS cache and the re-fetch limit are shared across requests.
 */
export class OidcVerifier {
  private entry: JwksEntry | null = null;
  private lastFetchAt = Number.NEGATIVE_INFINITY;
  private inflight: Promise<JwksEntry | null> | null = null;

  constructor(
    readonly issuer: string,
    readonly clientId: string,
    /** From discovery; defaults to `<issuer>/.well-known/jwks.json`. */
    readonly jwksUri: string = jwksUrl(issuer),
  ) {}

  private async fetchJwks(fetchImpl: typeof fetch, nowMs: number): Promise<JwksEntry | null> {
    this.lastFetchAt = nowMs;
    try {
      const res = await fetchImpl(this.jwksUri, {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) return null;
      const body = (await res.json()) as { keys?: unknown };
      if (!Array.isArray(body.keys)) return null;
      const keys = new Map<string, CryptoKey>();
      for (const k of body.keys as Jwk[]) {
        if (!k || k.kty !== "EC" || k.crv !== "P-256" || typeof k.kid !== "string" || k.kid.length === 0 || k.kid.length > 256) continue;
        if (typeof k.x !== "string" || typeof k.y !== "string") continue;
        if (k.use !== undefined && k.use !== "sig") continue;
        if (k.alg !== undefined && k.alg !== "ES256") continue;
        try {
          keys.set(
            k.kid,
            await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: k.x, y: k.y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, [
              "verify",
            ]),
          );
        } catch {
          // A malformed key is skipped; tokens signed with it fail as unknown_kid.
        }
      }
      const entry = { keys, fetchedAt: nowMs };
      this.entry = entry;
      return entry;
    } catch {
      return null;
    }
  }

  private async load(fetchImpl: typeof fetch, nowMs: number): Promise<JwksEntry | null> {
    this.inflight ??= this.fetchJwks(fetchImpl, nowMs).finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async keyFor(kid: string, fetchImpl: typeof fetch, nowMs: number): Promise<CryptoKey> {
    let entry = this.entry;
    if (!entry || nowMs - entry.fetchedAt > JWKS_MAX_AGE_MS) {
      entry = await this.load(fetchImpl, nowMs);
      if (!entry) throw new OidcTokenError("jwks_unavailable");
    }
    const key = entry.keys.get(kid);
    if (key) return key;
    // Unknown kid: the issuer may have rotated. Re-read, rate-limited.
    if (nowMs - this.lastFetchAt < JWKS_REFETCH_MIN_MS) throw new OidcTokenError("unknown_kid");
    const fresh = await this.load(fetchImpl, nowMs);
    if (!fresh) throw new OidcTokenError("jwks_unavailable");
    const again = fresh.keys.get(kid);
    if (!again) throw new OidcTokenError("unknown_kid");
    return again;
  }

  /** Verify an access token. Throws `OidcTokenError` (closed code) on any failure. */
  async verify(token: unknown, fetchImpl: typeof fetch, nowMs: number): Promise<OidcIdentity> {
    if (typeof token !== "string" || token.length > MAX_TOKEN_CHARS) throw new OidcTokenError("malformed");
    const parts = token.split(".");
    if (parts.length !== 3) throw new OidcTokenError("malformed");
    const [h, p, s] = parts as [string, string, string];
    const header = decodeJson(h);
    const claims = decodeJson(p);
    const sig = b64urlDecode(s);
    if (!header || !claims || !sig) throw new OidcTokenError("malformed");
    if (header.alg !== "ES256" || typeof header.kid !== "string") throw new OidcTokenError("alg");
    if (sig.length !== 64) throw new OidcTokenError("signature");

    const key = await this.keyFor(header.kid, fetchImpl, nowMs);
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, utf8(`${h}.${p}`));
    if (!ok) throw new OidcTokenError("signature");

    if (claims.iss !== this.issuer) throw new OidcTokenError("iss");
    if (claims.aud !== this.clientId) throw new OidcTokenError("aud");
    const nowS = Math.floor(nowMs / 1000);
    if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp + CLOCK_LEEWAY_S <= nowS) throw new OidcTokenError("exp");
    if (typeof claims.nbf === "number" && claims.nbf - CLOCK_LEEWAY_S > nowS) throw new OidcTokenError("exp");
    if (claims.type !== "user" || claims.mode !== "access") throw new OidcTokenError("type");

    const props = claims.properties;
    if (props === null || typeof props !== "object" || Array.isArray(props)) throw new OidcTokenError("subject");
    const { id, email, email_verified: verified } = props as Record<string, unknown>;
    if (typeof id !== "string" || id.length === 0 || id.length > MAX_ID_CHARS) throw new OidcTokenError("subject");
    const authTime = typeof claims.auth_time === "number" && Number.isFinite(claims.auth_time) ? claims.auth_time : null;
    return {
      id,
      email: verified !== false && typeof email === "string" ? email : null,
      exp: claims.exp,
      authTime,
      jti: typeof claims.jti === "string" && claims.jti.length > 0 && claims.jti.length <= 255 ? claims.jti : null,
    };
  }
}
