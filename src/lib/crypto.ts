/**
 * Standards-only crypto helpers (Web Crypto). Identical behaviour in
 * Cloudflare Workers and Node 20+ — no Node `crypto` module, no polyfills.
 */

const enc = new TextEncoder();

export function utf8(s: string): Uint8Array<ArrayBuffer> {
  return enc.encode(s) as Uint8Array<ArrayBuffer>;
}

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  const b64 = btoa(bin).replaceAll("+", "-").replaceAll("/", "_");
  let end = b64.length;
  while (end > 0 && b64.charCodeAt(end - 1) === 61 /* = */) end--;
  return b64.slice(0, end);
}

/** Strict base64url (no padding) decoder. Returns null on any invalid input. */
export function b64urlDecode(s: string): Uint8Array<ArrayBuffer> | null {
  if (s.length % 4 === 1) return null;
  for (let i = 0; i < s.length; i++) {
    if (!isB64urlChar(s.charCodeAt(i))) return null;
  }
  try {
    const bin = atob(s.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((s.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function isB64urlChar(c: number): boolean {
  return (
    (c >= 48 && c <= 57) || // 0-9
    (c >= 65 && c <= 90) || // A-Z
    (c >= 97 && c <= 122) || // a-z
    c === 45 || // -
    c === 95 // _
  );
}

export function b64urlJson(value: unknown): string {
  return b64urlEncode(utf8(JSON.stringify(value)));
}

export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

/** Opaque, unguessable token: base64url of `n` random bytes. */
export function randomToken(n = 32): string {
  return b64urlEncode(randomBytes(n));
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

/** Prefixed random identifier that satisfies tamma-brain `is_valid_id`. */
export function randomId(prefix: string): string {
  return `${prefix}_${toHex(randomBytes(16))}`;
}

export async function sha256(data: string | Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = typeof data === "string" ? utf8(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** base64url(SHA-256(utf8(s))) — the storage form of every bearer secret. */
export async function sha256B64url(s: string): Promise<string> {
  return b64urlEncode(await sha256(s));
}

export async function hmacSha256(key: string, message: string): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey("raw", utf8(key), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, utf8(message)));
}

/**
 * Constant-time string equality. Length is not secret here (all compared
 * values have public fixed formats), but content comparison never
 * short-circuits.
 */
export function ctEqual(a: string, b: string): boolean {
  const ab = utf8(a);
  const bb = utf8(b);
  let diff = ab.length ^ bb.length;
  const n = Math.max(ab.length, bb.length);
  for (let i = 0; i < n; i++) diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  return diff === 0;
}
