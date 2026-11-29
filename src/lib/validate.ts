/**
 * Input validation. Deliberately regex-free (char-code scans) so there is no
 * ReDoS surface and the rules mirror tamma-brain byte-for-byte.
 */
import { b64urlDecode, isB64urlChar } from "./crypto";

/** tamma-brain-protocol `limits::MAX_ID_CHARS`. */
export const MAX_ID_CHARS = 128;

/**
 * Mirror of `tamma_brain_core::util::is_valid_id`:
 * non-empty, ≤128 bytes, every byte ASCII alphanumeric or one of `- _ . :`.
 */
export function isValidId(s: unknown): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > MAX_ID_CHARS) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 || // -
      c === 95 || // _
      c === 46 || // .
      c === 58; // :
    if (!ok) return false;
  }
  return true;
}

/**
 * `cnf.jkt` / device key thumbprint: base64url (no padding) of a 32-byte
 * SHA-256 digest ⇒ exactly 43 chars that decode to 32 bytes.
 */
export function isKeyThumbprint(s: unknown): s is string {
  if (typeof s !== "string" || s.length !== 43) return false;
  const bytes = b64urlDecode(s);
  return bytes !== null && bytes.length === 32;
}

/** Opaque base64url secret of 32 random bytes (device codes etc.). */
export function isOpaqueToken(s: unknown, minLen = 43, maxLen = 128): s is string {
  if (typeof s !== "string" || s.length < minLen || s.length > maxLen) return false;
  for (let i = 0; i < s.length; i++) if (!isB64urlChar(s.charCodeAt(i))) return false;
  return true;
}

/** RFC 8628 §6.1 — consonant-only alphabet avoids vowels (no accidental words) and 0/O, 1/I. */
export const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";

/**
 * Normalise a user-typed code: uppercase, drop separators/spaces, require
 * exactly 8 alphabet chars, re-insert the hyphen. Returns null if invalid.
 */
export function normalizeUserCode(input: unknown): string | null {
  if (typeof input !== "string" || input.length > 32) return null;
  let raw = "";
  for (const ch of input.toUpperCase()) {
    if (ch === "-" || ch === " ") continue;
    if (!USER_CODE_ALPHABET.includes(ch)) return null;
    raw += ch;
  }
  if (raw.length !== 8) return null;
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

/** Free-text device label: trimmed, control chars stripped, ≤64 chars. */
export function sanitizeLabel(input: unknown): string | null {
  if (input === undefined || input === null) return null;
  if (typeof input !== "string") return null;
  let out = "";
  for (const ch of input) {
    const c = ch.codePointAt(0)!;
    if (c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0) || (c >= 0x200b && c <= 0x200f) || c === 0x2028 || c === 0x2029 || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) continue;
    out += ch;
  }
  out = out.trim();
  if (out.length === 0) return null;
  return [...out].slice(0, 64).join("");
}

/**
 * Pragmatic email validation + normalisation (lowercased, trimmed).
 * Exactly one "@", non-empty local part, a dotted domain, no whitespace or
 * control characters, ≤254 chars.
 */
export function normalizeEmail(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const email = input.trim().toLowerCase();
  if (email.length < 3 || email.length > 254) return null;
  const at = email.indexOf("@");
  if (at <= 0 || at !== email.lastIndexOf("@") || at === email.length - 1) return null;
  for (let i = 0; i < email.length; i++) {
    const c = email.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f || c === 0x22 || c === 0x3c || c === 0x3e || c === 0x5c || c === 0x2c || c === 0x3b) {
      return null;
    }
  }
  const domain = email.slice(at + 1);
  const dot = domain.indexOf(".");
  if (dot <= 0 || domain.endsWith(".") || domain.includes("..")) return null;
  return email;
}

/**
 * Open-redirect guard: accept only same-origin *relative paths*.
 * Must start with a single "/", must not start with "//" or "/\", must not
 * contain backslashes or control characters, ≤512 chars. Anything else
 * falls back to `fallback`.
 */
function isPlainRelativePath(s: string): boolean {
  if (s.length === 0 || s.length > 512) return false;
  if (!s.startsWith("/") || s.startsWith("//") || s.startsWith("/\\")) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 92 /* \ */) return false;
  }
  return true;
}

export function safeRedirect(input: unknown, fallback = "/account"): string {
  if (typeof input !== "string" || !isPlainRelativePath(input)) return fallback;
  try {
    const u = new URL(input, "https://same-origin.invalid");
    if (u.origin !== "https://same-origin.invalid") return fallback;
    // Dot-segment normalisation can turn "/a/..//evil" into "//evil":
    // re-validate the *normalised* output, not just the raw input.
    const out = u.pathname + u.search + u.hash;
    return isPlainRelativePath(out) ? out : fallback;
  } catch {
    return fallback;
  }
}
