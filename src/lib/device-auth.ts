/**
 * Device requests to this site, authenticated with the seat token the device
 * flow issued plus a proof signed by the device's own key.
 *
 *   Authorization:      Bearer <seat JWT>                  (src/lib/seat.ts)
 *   x-tamma-dpop:       <payload b64url>.<sig b64url>      (same format tamma-brain uses)
 *   x-tamma-device-key: <raw 32-byte Ed25519 public key, b64url>
 *
 * payload = { htm, htu, iat_ms, jti, device_id, ath }, signed with Ed25519
 * over the ASCII payload segment. `htu` is the request path, `ath` is
 * b64url(SHA-256(seat JWT)). This site stores only the key's thumbprint, so
 * the public key travels in its own header and must hash to the JWT's
 * `cnf.jkt` and the enrolled device's thumbprint.
 */
import type { Ctx } from "../context";
import { b64urlDecode, ctEqual, sha256, b64urlEncode, sha256B64url, utf8 } from "./crypto";
import { DEFAULT_ISSUER, getKeyring, SeatKeyConfigError, verifySeatJwt } from "./seat";
import { isValidId } from "./validate";

export const DPOP_HEADER = "x-tamma-dpop";
export const DEVICE_KEY_HEADER = "x-tamma-device-key";
/** A proof older or newer than this is refused. */
export const PROOF_MAX_SKEW_MS = 60_000;

export interface DeviceCaller {
  userId: string;
  accountId: string;
  deviceId: string;
  keyThumbprint: string;
}

export type DeviceAuthResult =
  | { ok: true; caller: DeviceCaller }
  | { ok: false; status: 401 | 503; error: "unauthenticated" | "invalid_proof" | "proof_replayed" | "device_revoked" | "issuer_unavailable" };

interface ProofClaims {
  htm?: unknown;
  htu?: unknown;
  iat_ms?: unknown;
  jti?: unknown;
  device_id?: unknown;
  ath?: unknown;
}

function isJti(v: unknown): v is string {
  if (typeof v !== "string" || v.length < 16 || v.length > 64) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95;
    if (!ok) return false;
  }
  return true;
}

export type KeyProofError = "invalid_proof" | "proof_replayed";

/**
 * Check a proof signed by a device key that this site does not hold yet (or
 * holds only as a thumbprint): the same `x-tamma-dpop` / `x-tamma-device-key`
 * format as above, but `ath` is the SHA-256 of `boundSecret` (the enrollment
 * code or refresh value the request carries) instead of a seat token. The key
 * must hash to `keyThumbprint` and the proof must name `deviceId`.
 *
 * This only checks; it writes nothing. The `jti` is made single use by
 * {@link recordKeyProof}, which a caller runs once the request is known to be
 * worth a write (for example once the enrollment code matched), so a stranger
 * with any key pair cannot make the site write for random codes.
 */
export async function checkKeyProof(
  c: Ctx,
  expect: { keyThumbprint: string; deviceId: string; boundSecret: string },
): Promise<{ ok: true; jtiKey: string } | { ok: false; error: "invalid_proof" }> {
  const bad = { ok: false as const, error: "invalid_proof" as const };
  const now = c.var.deps.now();
  const proof = c.req.header(DPOP_HEADER) ?? "";
  const pub = b64urlDecode(c.req.header(DEVICE_KEY_HEADER) ?? "");
  if (!pub || pub.length !== 32 || proof.length === 0 || proof.length > 4096) return bad;
  if (!ctEqual(b64urlEncode(await sha256(pub)), expect.keyThumbprint)) return bad;
  const dot = proof.indexOf(".");
  if (dot <= 0 || dot !== proof.lastIndexOf(".")) return bad;
  const payloadB64 = proof.slice(0, dot);
  const sig = b64urlDecode(proof.slice(dot + 1));
  const payloadBytes = b64urlDecode(payloadB64);
  if (!sig || sig.length !== 64 || !payloadBytes) return bad;
  try {
    const vk = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    if (!(await crypto.subtle.verify({ name: "Ed25519" }, vk, sig, utf8(payloadB64)))) return bad;
  } catch {
    return bad;
  }
  let p: ProofClaims;
  try {
    p = JSON.parse(new TextDecoder().decode(payloadBytes)) as ProofClaims;
  } catch {
    return bad;
  }
  if (p.htm !== c.req.method.toUpperCase() || p.htu !== c.req.path) return bad;
  if (typeof p.iat_ms !== "number" || Math.abs(p.iat_ms - now) > PROOF_MAX_SKEW_MS) return bad;
  if (!isJti(p.jti) || typeof p.device_id !== "string" || !ctEqual(p.device_id, expect.deviceId)) return bad;
  if (typeof p.ath !== "string" || !ctEqual(p.ath, await sha256B64url(expect.boundSecret))) return bad;
  return { ok: true, jtiKey: `${expect.keyThumbprint}:${p.jti}` };
}

/** Use up a checked proof's `jti`. False if it was already used (a replay). */
export async function recordKeyProof(c: Ctx, jtiKey: string): Promise<boolean> {
  const res = await c.env.DB.prepare("INSERT INTO device_proof_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT(jti) DO NOTHING")
    .bind(jtiKey, c.var.deps.now() + 2 * PROOF_MAX_SKEW_MS)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/** {@link checkKeyProof} and {@link recordKeyProof} together. */
export async function verifyKeyProof(
  c: Ctx,
  expect: { keyThumbprint: string; deviceId: string; boundSecret: string },
): Promise<{ ok: true } | { ok: false; error: KeyProofError }> {
  const checked = await checkKeyProof(c, expect);
  if (!checked.ok) return checked;
  if (!(await recordKeyProof(c, checked.jtiKey))) return { ok: false, error: "proof_replayed" };
  return { ok: true };
}

/**
 * Authenticate a device request. With `singleUse`, the proof's `jti` is
 * recorded and a second use is refused (all writes).
 */
export async function authenticateDevice(c: Ctx, opts: { singleUse: boolean }): Promise<DeviceAuthResult> {
  const fail = (error: "unauthenticated" | "invalid_proof" | "proof_replayed" | "device_revoked") => ({ ok: false as const, status: 401 as const, error });
  const auth = c.req.header("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return fail("unauthenticated");
  const jwt = auth.slice(7).trim();
  const now = c.var.deps.now();

  let keys;
  try {
    keys = (await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON)).publicKeys;
  } catch (e) {
    if (e instanceof SeatKeyConfigError) return { ok: false, status: 503, error: "issuer_unavailable" };
    throw e;
  }
  const claims = await verifySeatJwt(jwt, keys, { issuer: c.env.SEAT_ISSUER || DEFAULT_ISSUER, nowMs: now });
  if (!claims || typeof claims.cnf?.jkt !== "string") return fail("unauthenticated");

  // Proof of possession of the device key the seat token is bound to.
  const proof = c.req.header(DPOP_HEADER) ?? "";
  const pubB64 = c.req.header(DEVICE_KEY_HEADER) ?? "";
  const pub = b64urlDecode(pubB64);
  if (!pub || pub.length !== 32 || proof.length > 4096) return fail("invalid_proof");
  if (!ctEqual(b64urlEncode(await sha256(pub)), claims.cnf.jkt)) return fail("invalid_proof");
  const dot = proof.indexOf(".");
  if (dot <= 0 || dot !== proof.lastIndexOf(".")) return fail("invalid_proof");
  const payloadB64 = proof.slice(0, dot);
  const sig = b64urlDecode(proof.slice(dot + 1));
  const payloadBytes = b64urlDecode(payloadB64);
  if (!sig || sig.length !== 64 || !payloadBytes) return fail("invalid_proof");
  try {
    const vk = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    if (!(await crypto.subtle.verify({ name: "Ed25519" }, vk, sig, utf8(payloadB64)))) return fail("invalid_proof");
  } catch {
    return fail("invalid_proof");
  }
  let p: ProofClaims;
  try {
    p = JSON.parse(new TextDecoder().decode(payloadBytes)) as ProofClaims;
  } catch {
    return fail("invalid_proof");
  }
  if (p.htm !== c.req.method.toUpperCase() || p.htu !== c.req.path) return fail("invalid_proof");
  if (typeof p.iat_ms !== "number" || Math.abs(p.iat_ms - now) > PROOF_MAX_SKEW_MS) return fail("invalid_proof");
  if (!isJti(p.jti) || !isValidId(p.device_id) || typeof p.ath !== "string") return fail("invalid_proof");
  if (!ctEqual(p.ath, await sha256B64url(jwt))) return fail("invalid_proof");

  // The device must still be enrolled, on this account, for this person, with this key.
  const device = await c.env.DB.prepare(
    `SELECT key_thumbprint, user_id FROM desktop_devices
      WHERE account_id = ? AND device_id = ? AND revoked_at IS NULL`,
  )
    .bind(claims.tid, p.device_id)
    .first<{ key_thumbprint: string; user_id: string }>();
  if (!device || !ctEqual(device.key_thumbprint, claims.cnf.jkt) || device.user_id !== claims.sub) return fail("device_revoked");

  if (opts.singleUse) {
    const res = await c.env.DB.prepare("INSERT INTO device_proof_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT(jti) DO NOTHING")
      .bind(`${claims.cnf.jkt}:${p.jti}`, now + 2 * PROOF_MAX_SKEW_MS)
      .run();
    if ((res.meta.changes ?? 0) === 0) return fail("proof_replayed");
  }
  return { ok: true, caller: { userId: claims.sub, accountId: claims.tid, deviceId: p.device_id, keyThumbprint: claims.cnf.jkt } };
}
