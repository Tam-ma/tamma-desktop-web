/**
 * ES256 token checks for the OpenID Connect sign-in service (an OpenAuth
 * issuer such as Hamza Labs Auth).
 *
 * Three kinds of token arrive here, and none can pass as another:
 * - Access tokens (`verify`): `type: "user"`, `mode: "access"`, a non-empty
 *   `properties.id`, no `events` claim, and not typed as an event.
 * - Security Event Tokens (`verifySet`, RFC 8417/8935): header
 *   `typ: secevent+jwt`, an `events` claim, no `mode`/`type`/`properties`.
 * - Back-channel logout tokens (`verifyLogoutToken`, OIDC Back-Channel Logout
 *   1.0): the back-channel-logout event, no `nonce`, never typed
 *   `secevent+jwt`, no `mode`.
 *
 * All three share one JWS check: ES256 signature against the issuer's JWKS,
 * `iss`, `aud`, and a sane `iat`/`nbf` with a small leeway.
 *
 * Accounts key on `properties.id`, never `sub`: the service's `sub` is a hash
 * of the whole `properties` object, so it changes when the email or roles do.
 *
 * JWKS: cached per issuer. A token with an unknown `kid` re-reads the JWKS,
 * at most once per `JWKS_REFETCH_MIN_MS`. A failed read is not retried until
 * that interval has passed. If the JWKS can't be fetched, the token is
 * refused (fail closed). Responses are size-capped and redirects are refused.
 */
import { b64urlDecode, utf8 } from "./crypto";

export const CLOCK_LEEWAY_S = 60;
/** The service's guidance: re-read on an unknown kid at most every 30 seconds. */
export const JWKS_REFETCH_MIN_MS = 30_000;
/** The service publishes a new key an hour before it signs with it; re-read well within that. */
const JWKS_MAX_AGE_MS = 10 * 60 * 1000;
/** Largest discovery document or JWKS accepted. */
export const MAX_DOC_BYTES = 64 * 1024;
const MAX_TOKEN_CHARS = 16 * 1024;
const MAX_ID_CHARS = 255;
/** An event older than this is refused (the service retries for well under an hour). */
export const MAX_EVENT_AGE_S = 7 * 24 * 3600;

export const BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

export type OidcTokenErrorCode =
  | "malformed"
  | "alg"
  | "typ"
  | "jwks_unavailable"
  /** An unknown kid, and the JWKS was read too recently to read again: retry later. */
  | "jwks_cooldown"
  /** An unknown kid in a JWKS read just now: the token is not from the service. */
  | "unknown_kid"
  | "signature"
  | "iss"
  | "aud"
  | "exp"
  | "iat"
  | "type"
  | "subject"
  | "jti"
  | "event"
  | "nonce";

export class OidcTokenError extends Error {
  /** Closed code, safe to log: never a token, email or claim value. */
  constructor(readonly code: OidcTokenErrorCode) {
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
type Claims = Record<string, unknown>;

/** The identity a verified access token proves. */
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

/** A verified Security Event Token. */
export interface OidcSecurityEvent {
  jti: string;
  iat: number;
  /** The one event URI in `events`, and its payload. */
  event: string;
  payload: Record<string, unknown>;
  /** `seq`, if the service numbers its events per subject. */
  seq: number | null;
  /** `sub_id` when its format is `iss_sub` (the service's user id); null otherwise. */
  subject: string | null;
}

/** A verified back-channel logout token. */
export interface OidcLogout {
  jti: string;
  iat: number;
  /** `properties.id` when present, else `sub`. */
  subject: string;
}

function decodeJson(segment: string): Claims | null {
  const bytes = b64urlDecode(segment);
  if (!bytes) return null;
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Claims) : null;
  } catch {
    return null;
  }
}

function isObject(v: unknown): v is Claims {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function finite(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

function idString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= MAX_ID_CHARS;
}

export function jwksUrl(issuer: string): string {
  return `${issuer}/.well-known/jwks.json`;
}

/** A JSON body, read with a size cap (fails on anything larger). */
export async function readJsonCapped(res: Response, max = MAX_DOC_BYTES): Promise<unknown> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > max) throw new Error("too_large");
  if (!res.body) throw new Error("empty");
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      throw new Error("too_large");
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const ch of chunks) {
    all.set(ch, at);
    at += ch.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(all));
}

/**
 * Verifies tokens for one issuer. Keep one per isolate so the JWKS cache and
 * the re-fetch limit are shared across requests.
 */
export class OidcVerifier {
  private entry: JwksEntry | null = null;
  private lastFetchAt = Number.NEGATIVE_INFINITY;
  private lastFailedAt = Number.NEGATIVE_INFINITY;
  private inflight: Promise<JwksEntry | null> | null = null;

  constructor(
    readonly issuer: string,
    /** The audience of access tokens (`verify`). */
    readonly clientId: string,
    /** From discovery; defaults to `<issuer>/.well-known/jwks.json`. */
    readonly jwksUri: string = jwksUrl(issuer),
  ) {}

  private async fetchJwks(fetchImpl: typeof fetch, nowMs: number): Promise<JwksEntry | null> {
    this.lastFetchAt = nowMs;
    try {
      const res = await fetchImpl(this.jwksUri, {
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) throw new Error("status");
      const body = (await readJsonCapped(res)) as { keys?: unknown };
      if (!isObject(body) || !Array.isArray(body.keys)) throw new Error("shape");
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
      this.lastFailedAt = Number.NEGATIVE_INFINITY;
      return entry;
    } catch {
      this.lastFailedAt = nowMs;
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
    let readNow = false;
    if (!entry || nowMs - entry.fetchedAt > JWKS_MAX_AGE_MS) {
      // A failed read is not retried at once: fail closed until the interval passes.
      if (nowMs - this.lastFailedAt < JWKS_REFETCH_MIN_MS) throw new OidcTokenError("jwks_unavailable");
      entry = await this.load(fetchImpl, nowMs);
      if (!entry) throw new OidcTokenError("jwks_unavailable");
      readNow = true;
    }
    const key = entry.keys.get(kid);
    if (key) return key;
    // Read just now and still unknown: not one of the service's keys.
    if (readNow) throw new OidcTokenError("unknown_kid");
    // Unknown kid: the issuer may have rotated. Re-read, rate-limited; within the interval
    // the answer is "try again later", not "never".
    if (nowMs - this.lastFetchAt < JWKS_REFETCH_MIN_MS) throw new OidcTokenError("jwks_cooldown");
    const fresh = await this.load(fetchImpl, nowMs);
    if (!fresh) throw new OidcTokenError("jwks_unavailable");
    const again = fresh.keys.get(kid);
    if (!again) throw new OidcTokenError("unknown_kid");
    return again;
  }

  /**
   * The shared JWS check: ES256 signature, `iss`, `aud` (one of `audiences`;
   * an array only when `audArray`), and `nbf`/`iat` when present.
   */
  private async jws(
    token: unknown,
    fetchImpl: typeof fetch,
    nowMs: number,
    audiences: readonly string[],
    audArray: boolean,
  ): Promise<{ header: Claims; claims: Claims }> {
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
    const aud = claims.aud;
    const audOk =
      (typeof aud === "string" && audiences.includes(aud)) ||
      (audArray && Array.isArray(aud) && aud.length > 0 && aud.every((a) => typeof a === "string") && aud.some((a) => audiences.includes(a as string)));
    if (!audOk) throw new OidcTokenError("aud");

    const nowS = Math.floor(nowMs / 1000);
    if (claims.nbf !== undefined && (!finite(claims.nbf) || claims.nbf - CLOCK_LEEWAY_S > nowS)) throw new OidcTokenError("exp");
    if (claims.iat !== undefined && (!finite(claims.iat) || claims.iat - CLOCK_LEEWAY_S > nowS)) throw new OidcTokenError("iat");
    return { header, claims };
  }

  /** Verify an access token. Throws `OidcTokenError` (closed code) on any failure. */
  async verify(token: unknown, fetchImpl: typeof fetch, nowMs: number): Promise<OidcIdentity> {
    const { header, claims } = await this.jws(token, fetchImpl, nowMs, [this.clientId], false);
    if (isEventTyp(header.typ) || claims.events !== undefined) throw new OidcTokenError("typ");
    const nowS = Math.floor(nowMs / 1000);
    if (!finite(claims.exp) || claims.exp + CLOCK_LEEWAY_S <= nowS) throw new OidcTokenError("exp");
    if (claims.type !== "user" || claims.mode !== "access") throw new OidcTokenError("type");

    const props = claims.properties;
    if (!isObject(props)) throw new OidcTokenError("subject");
    const { id, email, email_verified: verified } = props;
    if (!idString(id)) throw new OidcTokenError("subject");
    const authTime = finite(claims.auth_time) ? claims.auth_time : null;
    return {
      id,
      email: verified !== false && typeof email === "string" ? email : null,
      exp: claims.exp,
      authTime,
      jti: idString(claims.jti) ? claims.jti : null,
    };
  }

  /** Verify a Security Event Token (RFC 8417) addressed to `audience`. */
  async verifySet(token: unknown, fetchImpl: typeof fetch, nowMs: number, audience: string): Promise<OidcSecurityEvent> {
    const { header, claims } = await this.jws(token, fetchImpl, nowMs, [audience], true);
    if (header.typ !== "secevent+jwt" && header.typ !== "application/secevent+jwt") throw new OidcTokenError("typ");
    // Never an access token: no access-token claims.
    if (claims.mode !== undefined || claims.type !== undefined || claims.properties !== undefined) throw new OidcTokenError("typ");
    const iat = requireIat(claims, nowMs);
    if (!idString(claims.jti)) throw new OidcTokenError("jti");
    const events = claims.events;
    if (!isObject(events)) throw new OidcTokenError("event");
    const uris = Object.keys(events);
    if (uris.length !== 1) throw new OidcTokenError("event");
    const event = uris[0]!;
    const payload = events[event];
    if (!isObject(payload)) throw new OidcTokenError("event");
    let seq: number | null = null;
    if (claims.seq !== undefined) {
      if (!finite(claims.seq) || !Number.isInteger(claims.seq) || claims.seq < 0) throw new OidcTokenError("event");
      seq = claims.seq;
    }
    let subject: string | null = null;
    const subId = claims.sub_id;
    if (isObject(subId) && subId.format === "iss_sub") {
      if (subId.iss !== this.issuer) throw new OidcTokenError("iss");
      if (!idString(subId.sub)) throw new OidcTokenError("subject");
      subject = subId.sub;
    }
    return { jti: claims.jti, iat, event, payload, seq, subject };
  }

  /** Verify a back-channel logout token addressed to one of `audiences`. */
  async verifyLogoutToken(token: unknown, fetchImpl: typeof fetch, nowMs: number, audiences: readonly string[]): Promise<OidcLogout> {
    const { header, claims } = await this.jws(token, fetchImpl, nowMs, audiences, true);
    if (header.typ !== undefined && header.typ !== "logout+jwt" && header.typ !== "application/logout+jwt" && header.typ !== "JWT") {
      throw new OidcTokenError("typ");
    }
    if (claims.mode !== undefined || claims.type !== undefined) throw new OidcTokenError("typ");
    if (claims.nonce !== undefined) throw new OidcTokenError("nonce");
    const iat = requireIat(claims, nowMs);
    if (claims.exp !== undefined && (!finite(claims.exp) || claims.exp + CLOCK_LEEWAY_S <= Math.floor(nowMs / 1000))) throw new OidcTokenError("exp");
    if (!idString(claims.jti)) throw new OidcTokenError("jti");
    const events = claims.events;
    if (!isObject(events) || !isObject(events[BACKCHANNEL_LOGOUT_EVENT])) throw new OidcTokenError("event");
    const props = claims.properties;
    const subject = isObject(props) && idString(props.id) ? props.id : idString(claims.sub) ? claims.sub : null;
    if (!subject) throw new OidcTokenError("subject");
    return { jti: claims.jti, iat, subject };
  }
}

function isEventTyp(typ: unknown): boolean {
  return typeof typ === "string" && /^(application\/)?(secevent|logout)\+jwt$/i.test(typ);
}

/** `iat` is required on events: present, not in the future, not ancient. */
function requireIat(claims: Claims, nowMs: number): number {
  const nowS = Math.floor(nowMs / 1000);
  if (!finite(claims.iat) || claims.iat - CLOCK_LEEWAY_S > nowS || nowS - claims.iat > MAX_EVENT_AGE_S) throw new OidcTokenError("iat");
  return claims.iat;
}
