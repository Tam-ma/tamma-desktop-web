import { describe, expect, it } from "vitest";
import { b64urlDecode, b64urlEncode, ctEqual } from "../src/lib/crypto";
import { isKeyThumbprint, isValidId, normalizeEmail, normalizeUserCode, sanitizeLabel } from "../src/lib/validate";

describe("is_valid_id parity with tamma-brain-core::util", () => {
  it("accepts ASCII alnum and - _ . : up to 128 bytes", () => {
    for (const ok of ["a", "Z9", "dev-1", "usr_abc", "a.b:c", "-leading", ".x", "x".repeat(128)]) expect(isValidId(ok)).toBe(true);
  });
  it("rejects empty, too long, whitespace, slashes, unicode", () => {
    for (const bad of ["", "x".repeat(129), "a b", "a/b", "a\n", "é", "a@b", null, 5]) expect(isValidId(bad)).toBe(false);
  });
});

describe("helpers", () => {
  it("key thumbprints are 43-char base64url SHA-256 digests", () => {
    const t = b64urlEncode(new Uint8Array(32).fill(7));
    expect(t).toHaveLength(43);
    expect(isKeyThumbprint(t)).toBe(true);
    expect(isKeyThumbprint(`${t.slice(0, 42)}+`)).toBe(false);
    expect(isKeyThumbprint(`${t}=`)).toBe(false);
    expect(isKeyThumbprint(b64urlEncode(new Uint8Array(31)))).toBe(false);
  });
  it("base64url round-trips and rejects padding / foreign chars", () => {
    const bytes = new Uint8Array([0, 251, 255, 1, 2]);
    expect(b64urlDecode(b64urlEncode(bytes))).toEqual(bytes);
    expect(b64urlDecode("ab+c")).toBeNull();
    expect(b64urlDecode("abc=")).toBeNull();
  });
  it("normalises user codes", () => {
    expect(normalizeUserCode("bcdf ghjk")).toBe("BCDF-GHJK");
    expect(normalizeUserCode("BCDF-GHJK")).toBe("BCDF-GHJK");
    expect(normalizeUserCode("ABCD-EFGH")).toBeNull(); // vowels not in alphabet
    expect(normalizeUserCode("BCDF-GHJ")).toBeNull();
  });
  it("normalises emails and labels", () => {
    expect(normalizeEmail(" A@B.Co ")).toBe("a@b.co");
    for (const bad of ["a", "a@b", "@b.co", "a@@b.co", "a b@c.co", "a@b..co", "a@b.co."]) expect(normalizeEmail(bad)).toBeNull();
    expect(sanitizeLabel("  My\u0000 Mac‮  ")).toBe("My Mac");
    expect(sanitizeLabel("x".repeat(100))).toHaveLength(64);
  });
  it("ctEqual", () => {
    expect(ctEqual("abc", "abc")).toBe(true);
    expect(ctEqual("abc", "abd")).toBe(false);
    expect(ctEqual("abc", "abcd")).toBe(false);
  });
});
