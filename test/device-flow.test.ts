import { beforeEach, describe, expect, it } from "vitest";
import { getKeyring, verifySeatJwt } from "../src/lib/seat";
import { createHarness, deviceKeyThumbprint, json, type Harness } from "./helpers/harness";

interface StartRes {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

describe("RFC 8628 device flow + seat JWT + refresh rotation (end to end)", () => {
  let h: Harness;
  let jkt: string;
  const deviceId = "desk-macbook.01:a";
  let brainCalls: Array<{ auth: string | null; body: unknown }>;

  beforeEach(async () => {
    h = await createHarness();
    jkt = await deviceKeyThumbprint();
    brainCalls = [];
    h.mock.on("https://brain.test/v1/devices/revoke", (_u, init) => {
      brainCalls.push({ auth: new Headers(init?.headers).get("authorization"), body: JSON.parse(String(init?.body)) });
      return json({ revoked: true });
    });
  });

  const start = async (body: Record<string, unknown> = { device_id: deviceId, key_thumbprint: jkt, label: "Studio MacBook" }) => {
    const res = await h.postJson("/api/v1/device/start", body);
    return { res, body: (await res.json()) as StartRes };
  };
  const poll = async (device_code: string, overrides: Record<string, unknown> = {}) => {
    const res = await h.postJson("/api/v1/device/poll", { device_code, device_id: deviceId, key_thumbprint: jkt, ...overrides });
    return { res, body: (await res.json()) as Record<string, unknown> };
  };

  it("start → pending → approve → approved JWT → refresh rotation → replay revokes family → revoke", async () => {
    // 1. start
    const { res, body: s } = await start();
    expect(res.status).toBe(200);
    expect(s.device_code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(s.user_code).toMatch(/^[B-DF-HJ-NP-TV-XZ]{4}-[B-DF-HJ-NP-TV-XZ]{4}$/);
    expect(s.verification_uri).toBe("https://desktop.test/device");
    expect(s.verification_uri_complete).toBe(`https://desktop.test/device?code=${s.user_code}`);
    expect(s.expires_in).toBe(600);
    expect(s.interval).toBe(5);
    // The raw device code is never stored.
    expect(h.db.get("SELECT 1 FROM device_auth_requests WHERE device_code_hash = ?", s.device_code)).toBeUndefined();

    // 2. pending, then slow_down when polled too fast
    expect((await poll(s.device_code)).body).toEqual({ status: "pending" });
    h.clock.now += 1000;
    expect((await poll(s.device_code)).body).toEqual({ status: "slow_down", interval: 10 });

    // 3. wrong device binding is rejected
    expect((await poll(s.device_code, { device_id: "other-device" })).res.status).toBe(400);
    expect((await poll(s.device_code, { key_thumbprint: await deviceKeyThumbprint() })).res.status).toBe(400);

    // 4. browser approves (session + CSRF); device page shows the request
    const { jar, csrf, userId, accountId } = await h.login("owner@example.com");
    const page = await h.request(`/device?code=${s.user_code.toLowerCase().replace("-", "")}`, { jar });
    const html = await page.text();
    expect(html).toContain("Studio MacBook");
    expect(html).toContain(deviceId);
    expect(html).toContain(jkt.slice(0, 8));
    expect((await h.postJson("/api/v1/device/approve", { user_code: s.user_code }, { jar })).status).toBe(403); // no CSRF
    const approve = await h.postJson("/api/v1/device/approve", { user_code: s.user_code }, { jar, csrf });
    expect(await approve.json()).toEqual({ status: "approved" });
    // Cannot be re-approved / denied once decided.
    expect((await h.postJson("/api/v1/device/deny", { user_code: s.user_code }, { jar, csrf })).status).toBe(404);

    // Upgrade the account so the token carries a paid tier.
    h.db.raw.prepare("UPDATE accounts SET seat_tier = 'pro', tamma_ai_enabled = 1 WHERE id = ?").run(accountId);

    // 5. approved
    h.clock.now += 5000;
    const approved = (await poll(s.device_code)).body as {
      status: string; seat_jwt: string; refresh_token: string; expires_at_ms: number;
      seat_tier: string; tamma_ai_enabled: boolean; brain_url: string;
    };
    expect(approved.status).toBe("approved");
    expect(approved.seat_tier).toBe("pro");
    expect(approved.tamma_ai_enabled).toBe(true);
    expect(approved.brain_url).toBe("https://brain.test");
    expect(approved.expires_at_ms).toBe((Math.floor(h.clock.now / 1000) + 900) * 1000);
    const ring = await getKeyring(h.env.SEAT_SIGNING_KEYS_JSON);
    const claims = await verifySeatJwt(approved.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now });
    expect(claims).toMatchObject({
      sub: userId, tid: accountId, aud: "tamma-brain", seat_tier: "pro", tamma_ai_enabled: true,
      surface: "desktop", cnf: { jkt },
    });
    // Device code is single use.
    h.clock.now += 5000;
    expect((await poll(s.device_code)).body).toEqual({ status: "expired" });
    const dev = h.db.get<{ refresh_token_hash: string; label: string }>("SELECT * FROM desktop_devices WHERE device_id = ?", deviceId)!;
    expect(dev.label).toBe("Studio MacBook");
    expect(dev.refresh_token_hash).not.toContain(approved.refresh_token.split(".")[1]!);

    // 6. refresh rotates and reads the LIVE tier (Stripe downgrade takes effect)
    h.db.raw.prepare("UPDATE accounts SET seat_tier = 'team' WHERE id = ?").run(accountId);
    const r1 = await h.postJson("/api/v1/token/refresh", { refresh_token: approved.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(r1.status).toBe(200);
    const rot1 = (await r1.json()) as { seat_jwt: string; refresh_token: string; seat_tier: string; tamma_ai_enabled: boolean; expires_at_ms: number };
    expect(rot1.seat_tier).toBe("team");
    expect(rot1.refresh_token).not.toBe(approved.refresh_token);
    expect(rot1.refresh_token.split(".")[0]).toBe(approved.refresh_token.split(".")[0]); // same family

    // wrong key thumbprint for refresh → 401, does not burn the token
    const wrongKey = await h.postJson("/api/v1/token/refresh", { refresh_token: rot1.refresh_token, device_id: deviceId, key_thumbprint: await deviceKeyThumbprint() });
    expect(wrongKey.status).toBe(401);

    const r2 = await h.postJson("/api/v1/token/refresh", { refresh_token: rot1.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(r2.status).toBe(200);
    const rot2 = (await r2.json()) as { refresh_token: string };

    // 7. replay of an already-rotated token ⇒ whole family revoked (+ brain tombstone)
    const replay = await h.postJson("/api/v1/token/refresh", { refresh_token: rot1.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(replay.status).toBe(401);
    expect(await replay.json()).toEqual({ error: "refresh_token_reused" });
    const afterReplay = await h.postJson("/api/v1/token/refresh", { refresh_token: rot2.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(afterReplay.status).toBe(401);
    expect(brainCalls).toEqual([
      { auth: "Bearer brain-admin-test", body: { device_id: deviceId, tenant_id: accountId, seat_id: userId } },
    ]);
    // A revoked device id is tombstoned: re-enrolment is denied.
    const again = await start();
    await h.postJson("/api/v1/device/approve", { user_code: again.body.user_code }, { jar, csrf });
    h.clock.now += 6000;
    expect((await poll(again.body.device_code)).body).toMatchObject({ status: "denied", reason: "device_revoked" });
  });

  it("token/revoke revokes the device and its refresh token", async () => {
    const { body: s } = await start();
    const { jar, csrf } = await h.login();
    await h.postJson("/api/v1/device/approve", { user_code: s.user_code }, { jar, csrf });
    const approved = (await poll(s.device_code)).body as { refresh_token: string };
    const bad = await h.postJson("/api/v1/token/revoke", { refresh_token: approved.refresh_token, device_id: deviceId, key_thumbprint: await deviceKeyThumbprint() });
    expect(await bad.json()).toEqual({ revoked: false });
    const ok = await h.postJson("/api/v1/token/revoke", { refresh_token: approved.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(await ok.json()).toEqual({ revoked: true });
    const twice = await h.postJson("/api/v1/token/revoke", { refresh_token: approved.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(await twice.json()).toEqual({ revoked: false });
    const refresh = await h.postJson("/api/v1/token/refresh", { refresh_token: approved.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(refresh.status).toBe(401);
    expect(brainCalls).toHaveLength(1);
  });

  it("account page revoke (session + CSRF) revokes in D1 and notifies tamma-brain", async () => {
    const { body: s } = await start();
    const { jar, csrf, accountId, userId } = await h.login();
    await h.postJson("/api/v1/device/approve", { user_code: s.user_code }, { jar, csrf });
    const approved = (await poll(s.device_code)).body as { refresh_token: string };

    const me = (await (await h.request("/api/v1/me", { jar })).json()) as { devices: Array<{ device_id: string }> };
    expect(me.devices.map((d) => d.device_id)).toEqual([deviceId]);
    expect(JSON.stringify(me)).not.toContain("hash");
    expect(JSON.stringify(me)).not.toContain(approved.refresh_token);

    const path = `/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`;
    expect((await h.postJson(path, {}, { jar })).status).toBe(403);
    expect((await h.postJson(path, {}, { jar, csrf, headers: { origin: "https://evil.example" } })).status).toBe(403);
    const res = await h.postJson(path, {}, { jar, csrf });
    expect(await res.json()).toEqual({ revoked: true });
    expect(brainCalls[0]!.body).toEqual({ device_id: deviceId, tenant_id: accountId, seat_id: userId });
    const refresh = await h.postJson("/api/v1/token/refresh", { refresh_token: approved.refresh_token, device_id: deviceId, key_thumbprint: jkt });
    expect(refresh.status).toBe(401);
    const me2 = (await (await h.request("/api/v1/me", { jar })).json()) as { devices: unknown[] };
    expect(me2.devices).toEqual([]);
  });

  it("deny and expiry are reported to the polling device", async () => {
    const { jar, csrf } = await h.login();
    const a = (await start()).body;
    await h.postJson("/api/v1/device/deny", { user_code: a.user_code }, { jar, csrf });
    expect((await poll(a.device_code)).body).toEqual({ status: "denied" });

    const b = (await start()).body;
    h.clock.now += 601_000;
    expect((await poll(b.device_code)).body).toEqual({ status: "expired" });
    expect((await h.postJson("/api/v1/device/approve", { user_code: b.user_code }, { jar, csrf })).status).toBe(404);
  });

  it("validates start/poll inputs strictly", async () => {
    for (const bad of [
      { device_id: "", key_thumbprint: jkt },
      { device_id: "has space", key_thumbprint: jkt },
      { device_id: "x".repeat(129), key_thumbprint: jkt },
      { device_id: "ok", key_thumbprint: "not-a-thumbprint" },
      { device_id: "ok", key_thumbprint: `${jkt}A` },
      { device_id: "ok", key_thumbprint: jkt, label: 42 },
    ]) {
      expect((await h.postJson("/api/v1/device/start", bad)).status).toBe(400);
    }
    expect((await h.postJson("/api/v1/device/poll", { device_code: "nope", device_id: deviceId, key_thumbprint: jkt })).status).toBe(400);
    expect((await h.postJson("/api/v1/device/poll", { device_code: "A".repeat(43), device_id: deviceId, key_thumbprint: jkt })).status).toBe(400);
    expect((await h.postJson("/api/v1/device/approve", { user_code: "ABCD-EFGH" })).status).toBe(401);
  });
});

describe("beta program and free-seat Lite entitlement", () => {
  const deviceId = "desk-beta.01:a";
  async function approveFreeAccount(env: Record<string, string>) {
    const h = await createHarness(env);
    const jkt = await deviceKeyThumbprint();
    const s = (await (await h.postJson("/api/v1/device/start", { device_id: deviceId, key_thumbprint: jkt, label: "Beta Mac" })).json()) as StartRes;
    const { jar, csrf, userId, accountId } = await h.login("beta@example.com");
    await h.postJson("/api/v1/device/approve", { user_code: s.user_code }, { jar, csrf });
    h.clock.now += 5000;
    const res = await h.postJson("/api/v1/device/poll", { device_code: s.device_code, device_id: deviceId, key_thumbprint: jkt });
    const body = (await res.json()) as {
      status: string;
      seat_jwt: string;
      refresh_token: string;
      seat_tier: string;
      tamma_ai_enabled: boolean;
    };
    return { h, jkt, userId, accountId, body };
  }

  it("gives a free signed-in account Pro (full Tamma Brain) while the beta is on", async () => {
    const { h, body } = await approveFreeAccount({ BETA_PROGRAM: "on" });
    expect(body.status).toBe("approved");
    expect(body.tamma_ai_enabled).toBe(true);
    expect(body.seat_tier).toBe("pro");
    const ring = await getKeyring(h.env.SEAT_SIGNING_KEYS_JSON);
    const claims = await verifySeatJwt(body.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now });
    expect(claims).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });
    expect(claims?.test_seat).toBeUndefined();
  });

  it("gives a real free user Tamma AI Lite (seat_tier: free, tamma_ai_enabled: true) on sign-in and refresh when beta is off", async () => {
    const { h, jkt, userId, accountId, body } = await approveFreeAccount({ BETA_PROGRAM: "" });
    expect(body.status).toBe("approved");
    expect(body.seat_tier).toBe("free");
    expect(body.tamma_ai_enabled).toBe(true);

    // D1 still stores `accounts.tamma_ai_enabled = 0` (paid flag off, no migration needed).
    expect(h.db.get("SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?", accountId)).toEqual({
      seat_tier: "free",
      tamma_ai_enabled: 0,
    });

    const ring = await getKeyring(h.env.SEAT_SIGNING_KEYS_JSON);
    const signInClaims = await verifySeatJwt(body.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now });
    expect(signInClaims).toMatchObject({
      sub: userId,
      tid: accountId,
      seat_tier: "free",
      tamma_ai_enabled: true,
      surface: "desktop",
      cnf: { jkt },
    });
    expect(signInClaims?.test_seat).toBeUndefined();

    // Refreshing also mints a verified JWT with `{ seat_tier: "free", tamma_ai_enabled: true }`.
    const r = await h.postJson("/api/v1/token/refresh", {
      refresh_token: body.refresh_token,
      device_id: deviceId,
      key_thumbprint: jkt,
    });
    expect(r.status).toBe(200);
    const refreshed = (await r.json()) as { seat_jwt: string; refresh_token: string; seat_tier: string; tamma_ai_enabled: boolean };
    expect(refreshed.seat_tier).toBe("free");
    expect(refreshed.tamma_ai_enabled).toBe(true);
    const refreshClaims = await verifySeatJwt(refreshed.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now });
    expect(refreshClaims).toMatchObject({
      sub: userId,
      tid: accountId,
      seat_tier: "free",
      tamma_ai_enabled: true,
      surface: "desktop",
      cnf: { jkt },
    });
    expect(refreshClaims?.test_seat).toBeUndefined();

    // Paid tier with stored tamma_ai_enabled = 0 stays fail-closed (`tamma_ai_enabled: false`).
    h.db.raw.prepare("UPDATE accounts SET seat_tier = 'pro', tamma_ai_enabled = 0 WHERE id = ?").run(accountId);
    const rPaidOff = await h.postJson("/api/v1/token/refresh", {
      refresh_token: refreshed.refresh_token,
      device_id: deviceId,
      key_thumbprint: jkt,
    });
    expect(rPaidOff.status).toBe(200);
    const paidOff = (await rPaidOff.json()) as { seat_jwt: string; seat_tier: string; tamma_ai_enabled: boolean };
    expect(paidOff.seat_tier).toBe("pro");
    expect(paidOff.tamma_ai_enabled).toBe(false);
    expect(await verifySeatJwt(paidOff.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now })).toMatchObject({
      seat_tier: "pro",
      tamma_ai_enabled: false,
    });
  });

  it("fails closed with 401 invalid_grant on refresh when the account row is missing or has an invalid tier", async () => {
    // 1. Account deleted between refresh rotation and mint() (e.g., racing erasure).
    const { h, jkt, userId, body } = await approveFreeAccount({ BETA_PROGRAM: "" });
    const db = h.db;
    const origPrepare = db.prepare.bind(db);
    db.prepare = (sql: string) => {
      const st = origPrepare(sql);
      if (!sql.includes("UPDATE desktop_devices SET refresh_token_hash")) return st;
      return {
        bind: (...a: unknown[]) => {
          const b = st.bind(...a);
          return {
            ...b,
            bind: b.bind.bind(b),
            first: async () => {
              const rotated = await b.first();
              // Simulate concurrent erasure deleting the user/account right after rotation.
              db.raw.prepare("DELETE FROM users WHERE id = ?").run(userId);
              return rotated;
            },
            run: b.run.bind(b),
            all: b.all.bind(b),
          } as typeof b;
        },
      } as typeof st;
    };
    const rDeleted = await h.postJson("/api/v1/token/refresh", {
      refresh_token: body.refresh_token,
      device_id: deviceId,
      key_thumbprint: jkt,
    });
    db.prepare = origPrepare;
    expect(rDeleted.status).toBe(401);
    expect(await rDeleted.json()).toEqual({ error: "invalid_grant" });

    // 2. Account row has an unrecognized seat_tier value.
    const second = await approveFreeAccount({ BETA_PROGRAM: "on" });
    const origPrepare2 = second.h.db.prepare.bind(second.h.db);
    second.h.db.prepare = (sql: string) => {
      const st = origPrepare2(sql);
      if (!sql.includes("SELECT seat_tier, tamma_ai_enabled FROM accounts")) return st;
      return {
        bind: (...a: unknown[]) => {
          const b = st.bind(...a);
          return {
            ...b,
            bind: b.bind.bind(b),
            first: async () => ({ seat_tier: "unknown_tier", tamma_ai_enabled: 1 }),
            run: b.run.bind(b),
            all: b.all.bind(b),
          } as typeof b;
        },
      } as typeof st;
    };
    const rBadTier = await second.h.postJson("/api/v1/token/refresh", {
      refresh_token: second.body.refresh_token,
      device_id: deviceId,
      key_thumbprint: second.jkt,
    });
    second.h.db.prepare = origPrepare2;
    expect(rBadTier.status).toBe(401);
    expect(await rBadTier.json()).toEqual({ error: "invalid_grant" });
  });
});
