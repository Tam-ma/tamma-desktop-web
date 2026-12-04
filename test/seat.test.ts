import { describe, expect, it } from "vitest";
import { b64urlDecode } from "../src/lib/crypto";
import { AUDIENCE, getKeyring, loadKeyring, mintSeatJwt, SeatKeyConfigError, verifySeatJwt, type PublicSeatKey } from "../src/lib/seat";
import { isValidId } from "../src/lib/validate";
import { createHarness, deviceKeyThumbprint, generateSeatKey, keyringJson, T0 } from "./helpers/harness";

const dec = (s: string) => JSON.parse(new TextDecoder().decode(b64urlDecode(s)!));

describe("EdDSA seat JWT (tamma-brain-core/src/auth.rs wire format)", () => {
  it("mints a compact EdDSA JWT with every SeatClaims field and verifies it", async () => {
    const key = await generateSeatKey("seat-2026-11");
    const ring = await loadKeyring(keyringJson(key));
    const jkt = await deviceKeyThumbprint();
    const { jwt } = await mintSeatJwt(ring, {
      issuer: "tamma-desktop-id",
      seatId: "usr_0123abcd",
      tenantId: "acct_4567ef",
      seatTier: "pro",
      tammaAiEnabled: true,
      keyThumbprint: jkt,
      nowMs: T0,
      ttlSeconds: 900,
    });

    const parts = jwt.split(".");
    expect(parts).toHaveLength(3);
    expect(dec(parts[0]!)).toEqual({ alg: "EdDSA", typ: "JWT", kid: "seat-2026-11" });

    const claims = dec(parts[1]!);
    const iat = Math.floor(T0 / 1000);
    expect(claims).toEqual({
      iss: "tamma-desktop-id",
      aud: "tamma-brain",
      sub: "usr_0123abcd",
      tid: "acct_4567ef",
      iat,
      nbf: iat,
      exp: iat + 900,
      seat_tier: "pro",
      tamma_ai_enabled: true,
      surface: "desktop",
      cnf: { jkt },
    });
    // Integer seconds (Rust u64), snake_case enums, jkt is 43-char b64url SHA-256.
    expect(Number.isInteger(claims.exp)).toBe(true);
    expect(claims.cnf.jkt).toHaveLength(43);
    expect(b64urlDecode(claims.cnf.jkt)).toHaveLength(32);
    expect(isValidId(claims.sub) && isValidId(claims.tid)).toBe(true);
    // 64-byte Ed25519 signature.
    expect(b64urlDecode(parts[2]!)).toHaveLength(64);

    const verified = await verifySeatJwt(jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: T0 + 1000 });
    expect(verified?.sub).toBe("usr_0123abcd");
  });

  it("signature covers ASCII(b64url(header).b64url(payload)) — independent Web Crypto verify", async () => {
    const key = await generateSeatKey("k1");
    const ring = await loadKeyring(keyringJson(key));
    const { jwt } = await mintSeatJwt(ring, {
      issuer: "i", seatId: "s", tenantId: "t", seatTier: "team", tammaAiEnabled: true,
      keyThumbprint: await deviceKeyThumbprint(), nowMs: T0, ttlSeconds: 60,
    });
    const [h, p, s] = jwt.split(".") as [string, string, string];
    const vk = await crypto.subtle.importKey("raw", b64urlDecode(key.public_key_b64url)!, { name: "Ed25519" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "Ed25519" }, vk, b64urlDecode(s)!, new TextEncoder().encode(`${h}.${p}`))).toBe(true);
  });

  it("rejects tampering, wrong issuer/audience, expiry and unknown kid", async () => {
    const key = await generateSeatKey("k1");
    const ring = await loadKeyring(keyringJson(key));
    const input = {
      issuer: "tamma-desktop-id", seatId: "s1", tenantId: "t1", seatTier: "free" as const, tammaAiEnabled: false,
      keyThumbprint: await deviceKeyThumbprint(), nowMs: T0, ttlSeconds: 900,
    };
    const { jwt } = await mintSeatJwt(ring, input);
    const [h, p, s] = jwt.split(".") as [string, string, string];
    const forged = Buffer.from(JSON.stringify({ ...dec(p), seat_tier: "enterprise", tamma_ai_enabled: true })).toString("base64url");
    const opts = { issuer: "tamma-desktop-id", nowMs: T0 };
    expect(await verifySeatJwt(`${h}.${forged}.${s}`, ring.publicKeys, opts)).toBeNull();
    expect(await verifySeatJwt(jwt, ring.publicKeys, { ...opts, issuer: "other" })).toBeNull();
    expect(await verifySeatJwt(jwt, ring.publicKeys, { ...opts, audience: "other" })).toBeNull();
    expect(await verifySeatJwt(jwt, ring.publicKeys, { ...opts, nowMs: T0 + 900_000 })).toBeNull();
    const other = await loadKeyring(keyringJson(await generateSeatKey("k2")));
    expect(await verifySeatJwt(jwt, other.publicKeys, opts)).toBeNull();
  });

  it("allows free tier to carry tamma_ai_enabled: true for Tamma AI Lite, while preserving false as a fail-closed kill-switch", async () => {
    const ring = await loadKeyring(keyringJson(await generateSeatKey("k1")));
    const jkt = await deviceKeyThumbprint();

    const freeLite = await mintSeatJwt(ring, {
      issuer: "i", seatId: "s", tenantId: "t", seatTier: "free", tammaAiEnabled: true,
      keyThumbprint: jkt, nowMs: T0, ttlSeconds: 60,
    });
    expect(freeLite.claims.seat_tier).toBe("free");
    expect(freeLite.claims.tamma_ai_enabled).toBe(true);
    const verifiedFreeLite = await verifySeatJwt(freeLite.jwt, ring.publicKeys, { issuer: "i", nowMs: T0 });
    expect(verifiedFreeLite).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true });

    const freeOff = await mintSeatJwt(ring, {
      issuer: "i", seatId: "s", tenantId: "t", seatTier: "free", tammaAiEnabled: false,
      keyThumbprint: jkt, nowMs: T0, ttlSeconds: 60,
    });
    expect(freeOff.claims.seat_tier).toBe("free");
    expect(freeOff.claims.tamma_ai_enabled).toBe(false);
    expect(await verifySeatJwt(freeOff.jwt, ring.publicKeys, { issuer: "i", nowMs: T0 })).toMatchObject({
      seat_tier: "free",
      tamma_ai_enabled: false,
    });

    const proOff = await mintSeatJwt(ring, {
      issuer: "i", seatId: "s", tenantId: "t", seatTier: "pro", tammaAiEnabled: false,
      keyThumbprint: jkt, nowMs: T0, ttlSeconds: 60,
    });
    expect(proOff.claims.seat_tier).toBe("pro");
    expect(proOff.claims.tamma_ai_enabled).toBe(false);
    expect(await verifySeatJwt(proOff.jwt, ring.publicKeys, { issuer: "i", nowMs: T0 })).toMatchObject({
      seat_tier: "pro",
      tamma_ai_enabled: false,
    });
  });

  it("refuses ids tamma-brain would reject and malformed key configs", async () => {
    const ring = await loadKeyring(keyringJson(await generateSeatKey("k1")));
    const base = { issuer: "i", tenantId: "t", seatTier: "pro" as const, tammaAiEnabled: true, keyThumbprint: await deviceKeyThumbprint(), nowMs: T0, ttlSeconds: 60 };
    await expect(mintSeatJwt(ring, { ...base, seatId: "bad id" })).rejects.toThrow();
    await expect(mintSeatJwt(ring, { ...base, seatId: "s", keyThumbprint: "short" })).rejects.toThrow();
    await expect(loadKeyring(undefined)).rejects.toBeInstanceOf(SeatKeyConfigError);
    await expect(loadKeyring("{")).rejects.toBeInstanceOf(SeatKeyConfigError);
    const k = await generateSeatKey("k1");
    await expect(loadKeyring(JSON.stringify({ active_kid: "k1", keys: [{ kid: "k1", public_key_b64url: k.public_key_b64url }] }))).rejects.toBeInstanceOf(SeatKeyConfigError);
  });

  it("publishes active + grace keys at /.well-known/tamma-seat-keys.json and they verify minted tokens", async () => {
    const active = await generateSeatKey("seat-new");
    const grace = await generateSeatKey("seat-old");
    const h = await createHarness({ SEAT_SIGNING_KEYS_JSON: keyringJson(active, [grace]) });
    const res = await h.request("/.well-known/tamma-seat-keys.json");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { issuer: string; audience: string; keys: PublicSeatKey[]; tamma_brain_seat_pubkeys: string };
    expect(body.issuer).toBe("tamma-desktop-id");
    expect(body.audience).toBe(AUDIENCE);
    expect(body.keys).toEqual([
      { kid: "seat-new", alg: "EdDSA", public_key_b64url: active.public_key_b64url },
      { kid: "seat-old", alg: "EdDSA", public_key_b64url: grace.public_key_b64url },
    ]);
    expect(body.tamma_brain_seat_pubkeys).toBe(`seat-new:${active.public_key_b64url},seat-old:${grace.public_key_b64url}`);
    // Never leaks private material.
    expect(JSON.stringify(body)).not.toContain(active.private_key_b64url);

    const ring = await getKeyring(h.env.SEAT_SIGNING_KEYS_JSON);
    const { jwt } = await mintSeatJwt(ring, {
      issuer: body.issuer, seatId: "usr_1", tenantId: "acct_1", seatTier: "pro", tammaAiEnabled: true,
      keyThumbprint: await deviceKeyThumbprint(), nowMs: T0, ttlSeconds: 900,
    });
    expect(await verifySeatJwt(jwt, body.keys, { issuer: body.issuer, nowMs: T0 })).not.toBeNull();
  });

  it("returns 503 (not 500) when signing keys are not configured", async () => {
    const h = await createHarness({ SEAT_SIGNING_KEYS_JSON: "" });
    expect((await h.request("/.well-known/tamma-seat-keys.json")).status).toBe(503);
  });
});
