/**
 * EdDSA (Ed25519) Seat JWT issuer.
 *
 * Wire format is pinned to `tamma-brain-core/src/auth.rs` (`SeatClaims`,
 * `SeatVerifier::verify_uncached`):
 *   header  { alg: "EdDSA", typ: "JWT", kid }
 *   payload { iss, aud: "tamma-brain", sub, tid, iat, nbf, exp, seat_tier,
 *             tamma_ai_enabled, surface: "desktop", cnf: { jkt }, test_seat? }
 *   sig     Ed25519 over ASCII(b64url(header) + "." + b64url(payload))
 * `sub` (seat) and `tid` (tenant) must satisfy `is_valid_id`.
 */
import type { SeatTier } from "../env";
import { b64urlDecode, b64urlEncode, b64urlJson, utf8 } from "./crypto";
import { isKeyThumbprint, isValidId } from "./validate";

export const DEFAULT_ISSUER = "tamma-desktop-id";
export const AUDIENCE = "tamma-brain";
export const DEFAULT_TTL_SECONDS = 900;

export interface SeatClaims {
  iss: string;
  aud: string;
  sub: string;
  tid: string;
  iat: number;
  nbf: number;
  exp: number;
  seat_tier: SeatTier;
  tamma_ai_enabled: boolean;
  surface: "desktop";
  cnf: { jkt: string };
  /** Present (and true) only on an owner-made test seat; see docs/TEST-SEATS.md. */
  test_seat?: true;
}

/** One entry of `SEAT_SIGNING_KEYS_JSON.keys`. */
interface RawKey {
  kid: string;
  /** base64url Ed25519 public key (32 bytes). */
  public_key_b64url: string;
  /** base64url Ed25519 private seed (32 bytes). Omit for grace-period (verify-only) keys. */
  private_key_b64url?: string;
}

export interface PublicSeatKey {
  kid: string;
  alg: "EdDSA";
  public_key_b64url: string;
}

export interface SeatKeyring {
  activeKid: string;
  signingKey: SigningKey;
  publicKeys: PublicSeatKey[];
}

/** Portable across Workers and Node lib typings. */
type SigningKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

export class SeatKeyConfigError extends Error {}

/**
 * Parse `SEAT_SIGNING_KEYS_JSON`:
 * `{ "active_kid": "seat-2026-11", "keys": [ { kid, public_key_b64url, private_key_b64url? } ] }`.
 * Keys without a private part are published for verification only (rotation grace).
 */
export async function loadKeyring(json: string | undefined): Promise<SeatKeyring> {
  if (!json) throw new SeatKeyConfigError("SEAT_SIGNING_KEYS_JSON is not configured");
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new SeatKeyConfigError("SEAT_SIGNING_KEYS_JSON is not valid JSON");
  }
  const cfg = parsed as { active_kid?: unknown; keys?: unknown };
  if (!isValidId(cfg.active_kid) || !Array.isArray(cfg.keys) || cfg.keys.length === 0) {
    throw new SeatKeyConfigError("SEAT_SIGNING_KEYS_JSON must have active_kid and keys[]");
  }
  const publicKeys: PublicSeatKey[] = [];
  let signingKey: SigningKey | null = null;
  const seen = new Set<string>();
  for (const k of cfg.keys as RawKey[]) {
    if (!k || !isValidId(k.kid) || seen.has(k.kid)) throw new SeatKeyConfigError("invalid or duplicate kid");
    seen.add(k.kid);
    const pub = typeof k.public_key_b64url === "string" ? b64urlDecode(k.public_key_b64url) : null;
    if (!pub || pub.length !== 32) throw new SeatKeyConfigError(`key ${k.kid}: public key must be 32 bytes`);
    publicKeys.push({ kid: k.kid, alg: "EdDSA", public_key_b64url: k.public_key_b64url });
    if (k.kid === cfg.active_kid) {
      const seed = typeof k.private_key_b64url === "string" ? b64urlDecode(k.private_key_b64url) : null;
      if (!seed || seed.length !== 32) {
        throw new SeatKeyConfigError(`active key ${k.kid}: private key must be 32 bytes`);
      }
      signingKey = await crypto.subtle.importKey(
        "jwk",
        { kty: "OKP", crv: "Ed25519", x: k.public_key_b64url, d: k.private_key_b64url },
        { name: "Ed25519" },
        false,
        ["sign"],
      );
    }
  }
  if (!signingKey) throw new SeatKeyConfigError("active_kid does not match a key with a private part");
  // Active key first so single-key verifiers pick it up.
  publicKeys.sort((a, b) => (a.kid === cfg.active_kid ? -1 : b.kid === cfg.active_kid ? 1 : 0));
  return { activeKid: cfg.active_kid, signingKey, publicKeys };
}

export interface MintInput {
  issuer: string;
  seatId: string;
  tenantId: string;
  seatTier: SeatTier;
  tammaAiEnabled: boolean;
  keyThumbprint: string;
  nowMs: number;
  ttlSeconds: number;
  /** Mark the token as an owner-made test seat's (`test_seat: true`). */
  testSeat?: boolean;
}

export async function mintSeatJwt(
  ring: SeatKeyring,
  input: MintInput,
): Promise<{ jwt: string; claims: SeatClaims }> {
  if (!isValidId(input.seatId) || !isValidId(input.tenantId)) throw new Error("seat/tenant id invalid");
  if (!isKeyThumbprint(input.keyThumbprint)) throw new Error("key thumbprint invalid");
  const iat = Math.floor(input.nowMs / 1000);
  const claims: SeatClaims = {
    iss: input.issuer,
    aud: AUDIENCE,
    sub: input.seatId,
    tid: input.tenantId,
    iat,
    nbf: iat,
    exp: iat + input.ttlSeconds,
    seat_tier: input.seatTier,
    // `free` + `tamma_ai_enabled: true` entitles Tamma AI Lite; full Tamma Brain
    // still rejects `seat_tier === "free"` via `SeatClaims::has_tamma_ai`.
    tamma_ai_enabled: input.tammaAiEnabled,
    surface: "desktop",
    cnf: { jkt: input.keyThumbprint },
    ...(input.testSeat === true ? { test_seat: true as const } : {}),
  };
  const signingInput = `${b64urlJson({ alg: "EdDSA", typ: "JWT", kid: ring.activeKid })}.${b64urlJson(claims)}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ring.signingKey, utf8(signingInput)));
  return { jwt: `${signingInput}.${b64urlEncode(sig)}`, claims };
}

/**
 * Reference verifier mirroring `SeatVerifier::verify_uncached` (used by tests
 * and available for operators). Returns claims or null.
 */
export async function verifySeatJwt(
  jwt: string,
  keys: PublicSeatKey[],
  opts: { issuer: string; audience?: string; nowMs: number },
): Promise<SeatClaims | null> {
  if (jwt.length === 0 || jwt.length > 4096) return null;
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts as [string, string, string];
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlDecode(h) ?? new Uint8Array())) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== "EdDSA") return null;
    const key = header.kid ? keys.find((k) => k.kid === header.kid) : keys.length === 1 ? keys[0] : undefined;
    if (!key) return null;
    const sig = b64urlDecode(s);
    const pub = b64urlDecode(key.public_key_b64url);
    if (!sig || sig.length !== 64 || !pub) return null;
    const vk = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, vk, sig, utf8(`${h}.${p}`));
    if (!ok) return null;
    const claims = JSON.parse(new TextDecoder().decode(b64urlDecode(p) ?? new Uint8Array())) as SeatClaims;
    if (claims.iss !== opts.issuer || claims.aud !== (opts.audience ?? AUDIENCE)) return null;
    if (claims.exp * 1000 <= opts.nowMs) return null;
    if (typeof claims.nbf === "number" && claims.nbf * 1000 > opts.nowMs + 30_000) return null;
    if (!isValidId(claims.sub) || !isValidId(claims.tid)) return null;
    return claims;
  } catch {
    return null;
  }
}

export function ttlFromEnv(raw: string | undefined): number {
  const n = raw ? Number.parseInt(raw, 10) : DEFAULT_TTL_SECONDS;
  if (!Number.isFinite(n) || n < 60 || n > 3600) return DEFAULT_TTL_SECONDS;
  return n;
}

let cachedRing: { json: string; ring: Promise<SeatKeyring> } | null = null;

/** Per-isolate cache of the parsed keyring (re-parsed only if the secret changes). */
export function getKeyring(json: string | undefined): Promise<SeatKeyring> {
  if (cachedRing && cachedRing.json === json) return cachedRing.ring;
  const ring = loadKeyring(json);
  cachedRing = { json: json ?? "", ring };
  ring.catch(() => {
    if (cachedRing?.ring === ring) cachedRing = null;
  });
  return ring;
}
