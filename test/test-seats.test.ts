import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Ctx } from "../src/context";
import { b64urlDecode, b64urlEncode, b64urlJson, hmacSha256, randomToken, sha256, sha256B64url, utf8 } from "../src/lib/crypto";
import { createSession, SESSION_COOKIE } from "../src/lib/session";
import { getKeyring, verifySeatJwt } from "../src/lib/seat";
import { signInWithMethod } from "../src/lib/users";
import { FRESH_SIGN_IN_WINDOW_MS } from "../src/lib/action-levels";
import { ENROLLMENT_CODE_TTL_MS, TEST_SEAT_REFRESH_MIN_INTERVAL_MS } from "../src/lib/test-seats";
import { CookieJar, createHarness, json, type Harness } from "./helpers/harness";

const ADMIN = "owner@example.com";

interface Key {
  deviceId: string;
  jkt: string;
  pubB64: string;
  sign(payload: string): Promise<string>;
}

/** A device key generated at runtime (never the real keychain). */
async function deviceKey(deviceId: string): Promise<Key> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as webcrypto.CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    deviceId,
    jkt: b64urlEncode(await sha256(raw)),
    pubB64: b64urlEncode(raw),
    async sign(payload: string) {
      return b64urlEncode(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, utf8(payload))));
    },
  };
}

let jti = 0;
async function proof(h: Harness, k: Key, path: string, boundSecret: string, over: Record<string, unknown> = {}) {
  const payload = b64urlJson({
    htm: "POST",
    htu: path,
    iat_ms: h.clock.now,
    jti: `tsjti${String(++jti).padStart(16, "0")}`,
    device_id: k.deviceId,
    ath: await sha256B64url(boundSecret),
    ...over,
  });
  return { "x-tamma-dpop": `${payload}.${await k.sign(payload)}`, "x-tamma-device-key": k.pubB64 };
}

function claimsOf(jwt: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlDecode(jwt.split(".")[1]!)!)) as Record<string, unknown>;
}

function mockBrain(h: Harness) {
  const calls: string[] = [];
  h.mock.on("https://brain.test/v1/devices/revoke", (u) => {
    calls.push(u.pathname);
    return json({ revoked: true });
  });
  h.mock.on("https://brain.test/v1/seats/erase", (u) => {
    calls.push(u.pathname);
    return json({ erased: true, logged: true });
  });
  return calls;
}

async function setup(env: Parameters<typeof createHarness>[0] = {}) {
  const h = await createHarness({ ADMIN_EMAILS: ADMIN, ...env });
  const brainCalls = mockBrain(h);
  const admin = await h.login(ADMIN);
  const create = async (plan: string, label = "bench setup 2") =>
    h.postJson("/api/v1/admin/test-seats", { label, plan }, { jar: admin.jar, csrf: admin.csrf });
  const code = async (accountId: string) =>
    h.postJson(`/api/v1/admin/test-seats/${accountId}/enrollment-code`, {}, { jar: admin.jar, csrf: admin.csrf });
  const enroll = async (k: Key, enrollmentCode: string, headers?: Record<string, string>) =>
    h.postJson(
      "/api/v1/test-seats/enroll",
      { enrollment_code: enrollmentCode, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: headers ?? (await proof(h, k, "/api/v1/test-seats/enroll", enrollmentCode)) },
    );
  const refresh = async (k: Key, refreshToken: string, withProof = true) =>
    h.postJson(
      "/api/v1/token/refresh",
      { refresh_token: refreshToken, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: withProof ? await proof(h, k, "/api/v1/token/refresh", refreshToken) : {} },
    );
  const revoke = async (accountId: string) =>
    h.postJson(`/api/v1/admin/test-seats/${accountId}/revoke`, {}, { jar: admin.jar, csrf: admin.csrf });
  /** Make a seat, issue a code and enrol one device. */
  const enrolled = async (plan = "paid") => {
    const made = (await (await create(plan)).json()) as { account_id: string; seat_id: string };
    const issued = (await (await code(made.account_id)).json()) as { enrollment_code: string };
    const k = await deviceKey("bench-1");
    const res = await enroll(k, issued.enrollment_code);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, any>;
    return { ...made, key: k, code: issued.enrollment_code, body };
  };
  return { h, admin, brainCalls, create, code, enroll, refresh, revoke, enrolled };
}

describe("test seats: making them", () => {
  it("only a platform admin can make one, with CSRF", async () => {
    const t = await setup();
    const other = await t.h.login("someone@example.com");
    expect((await t.h.postJson("/api/v1/admin/test-seats", { label: "x", plan: "paid" })).status).toBe(401);
    expect((await t.h.postJson("/api/v1/admin/test-seats", { label: "x", plan: "paid" }, { jar: other.jar, csrf: other.csrf })).status).toBe(403);
    expect((await t.h.postJson("/api/v1/admin/test-seats", { label: "x", plan: "paid" }, { jar: t.admin.jar })).status).toBe(403);
    expect((await t.create("gold")).status).toBe(400);
    expect((await t.create("paid", "")).status).toBe(400);

    const res = await t.create("paid");
    expect(res.status).toBe(200);
    const made = (await res.json()) as { account_id: string; seat_id: string; test_seat: boolean };
    expect(made.test_seat).toBe(true);
    // No GitHub (or any) identity, an undeliverable address, the plan's entitlement.
    expect(t.h.db.get("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = ?", made.seat_id)).toEqual({ n: 0 });
    const user = t.h.db.get<{ email: string }>("SELECT email FROM users WHERE id = ?", made.seat_id)!;
    expect(user.email.endsWith("@test-seat.invalid")).toBe(true);
    expect(t.h.db.get("SELECT seat_tier, tamma_ai_enabled, stripe_customer_id FROM accounts WHERE id = ?", made.account_id)).toEqual({
      seat_tier: "pro",
      tamma_ai_enabled: 1,
      stripe_customer_id: null,
    });
  });

  it("can never sign in: no session cookie loads, createSession refuses, and its address is refused by email and OIDC sign-in", async () => {
    const t = await setup();
    const { account_id, seat_id } = await t.enrolled();
    const seatEmail = t.h.db.get<{ email: string }>("SELECT email FROM users WHERE id = ?", seat_id)!.email;

    // A cookie whose hash is a real session row for the seat, sent on a real request: not signed in.
    const cookieFor = async (userId: string, accountId: string) => {
      const token = randomToken(32);
      const idHash = b64urlEncode(await hmacSha256(t.h.env.SESSION_SECRET!, `session:${token}`));
      t.h.db.raw
        .prepare("INSERT INTO sessions (id_hash, user_id, account_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, 'c', ?, ?)")
        .run(idHash, userId, accountId, t.h.clock.now + 1e9, t.h.clock.now);
      const jar = new CookieJar();
      jar.set(SESSION_COOKIE, token);
      return jar;
    };
    expect((await t.h.request("/api/v1/me", { jar: await cookieFor(seat_id, account_id) })).status).toBe(401);
    // The same forged cookie for a customer does load, so the refusal above is the test seat's.
    expect((await t.h.request("/api/v1/me", { jar: await cookieFor(t.admin.userId, t.admin.accountId) })).status).toBe(200);

    // createSession itself refuses a test seat, before writing anything.
    const before = t.h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM sessions")!.n;
    const ctx = { env: t.h.env, var: { deps: { now: () => t.h.clock.now }, session: null } } as unknown as Ctx;
    await expect(createSession(ctx, seat_id, account_id)).rejects.toThrow();
    expect(t.h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM sessions")!.n).toBe(before);

    // An email link to its address is refused (the address is taken and never matched).
    const sent = t.h.email.sent.length;
    expect((await t.h.postJson("/auth/magic-link/start", { email: seatEmail })).status).toBe(200);
    const link = new URL(t.h.email.sent[sent]!.link);
    const jar = new CookieJar();
    expect((await t.h.request(link.pathname + link.search, { jar })).status).toBe(403);
    expect(jar.header()).not.toContain(SESSION_COOKIE);

    // So is an OIDC identity claiming the address, and nothing is linked to the seat.
    const oidc = await signInWithMethod(
      t.h.env.DB,
      { kind: "oidc", issuer: "https://auth.example.test", subject: "someone", email: seatEmail },
      t.h.clock.now,
    );
    expect(oidc).toEqual({ ok: false, reason: "email_in_use" });
    expect(t.h.db.get("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = ?", seat_id)).toEqual({ n: 0 });
    expect(t.h.db.get("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?", seat_id)).toEqual({ n: 1 });
  });

  it("fails closed when ADMIN_EMAILS is unset", async () => {
    const h = await createHarness({ ADMIN_EMAILS: undefined });
    const p = await h.login(ADMIN);
    expect((await h.postJson("/api/v1/admin/test-seats", { label: "x", plan: "paid" }, { jar: p.jar, csrf: p.csrf })).status).toBe(403);
  });

  it("is never a browser session, and is left out of customer counts but listed as a test seat", async () => {
    const t = await setup();
    const { account_id, seat_id } = await t.enrolled();
    // Even a session row written straight into D1 never loads.
    t.h.db.raw
      .prepare("INSERT INTO sessions (id_hash, user_id, account_id, csrf_token, expires_at, created_at) VALUES ('x', ?, ?, 'c', ?, ?)")
      .run(seat_id, account_id, t.h.clock.now + 1e9, t.h.clock.now);

    const analytics = (await (await t.h.request("/api/v1/admin/analytics", { jar: t.admin.jar })).json()) as Record<string, any>;
    // Only the admin's own (free) account is counted.
    expect(analytics.d1.totalAccounts).toBe(1);
    expect(analytics.d1.byTier.pro).toBe(0);
    expect(analytics.d1.tammaAiEnabled).toBe(0);
    expect(analytics.d1.activeDevices).toBe(0);

    const list = (await (await t.h.request("/api/v1/admin/test-seats", { jar: t.admin.jar })).json()) as { test_seats: any[] };
    expect(list.test_seats).toHaveLength(1);
    expect(list.test_seats[0]).toMatchObject({ account_id, seat_id, plan: "paid", active_devices: 1, revoked_at: null });
    expect(JSON.stringify(list)).not.toContain("@");

    const page = await (await t.h.request("/admin", { jar: t.admin.jar })).text();
    expect(page).toContain("Test seat");
    expect(page).toContain("bench setup 2");
    expect(page).not.toContain("test-seat.invalid");
  });
});

describe("test seats: enrollment codes", () => {
  it("works for a GitHub-only or non-fresh admin session, rejects non-admins and bad CSRF, is shown once and only its hash is stored", async () => {
    const t = await setup();
    const other = await t.h.login("someone@example.com");
    const made = (await (await t.create("paid")).json()) as { account_id: string };

    // Unauthenticated, non-admin, and missing CSRF are still rejected.
    expect((await t.h.postJson(`/api/v1/admin/test-seats/${made.account_id}/enrollment-code`, {})).status).toBe(401);
    expect(
      (await t.h.postJson(`/api/v1/admin/test-seats/${made.account_id}/enrollment-code`, {}, { jar: other.jar, csrf: other.csrf })).status,
    ).toBe(403);
    expect((await t.h.postJson(`/api/v1/admin/test-seats/${made.account_id}/enrollment-code`, {}, { jar: t.admin.jar })).status).toBe(403);

    // A GitHub-only admin session (fresh_auth_at = NULL) can issue an enrollment code.
    t.h.db.raw.prepare("UPDATE sessions SET fresh_auth_at = NULL WHERE user_id = ?").run(t.admin.userId);
    t.h.clock.now += FRESH_SIGN_IN_WINDOW_MS + 1;
    const res = await t.code(made.account_id);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    const { enrollment_code } = (await res.json()) as { enrollment_code: string };
    expect(enrollment_code).toMatch(/^tse_[A-Za-z0-9_-]{43}$/);
    const dump = JSON.stringify(t.h.db.raw.prepare("SELECT * FROM test_seat_enrollment_codes").all()) +
      JSON.stringify(t.h.db.raw.prepare("SELECT * FROM test_seat_events").all());
    expect(dump).not.toContain(enrollment_code);
    expect(dump).toContain(await sha256B64url(enrollment_code));
    // Events: ids and closed codes only.
    expect(dump).not.toContain("@");

    // Admin form POST also works for a GitHub-only admin (fresh_auth_at = NULL).
    const formRes = await t.h.postForm(`/api/v1/admin/test-seats/${made.account_id}/enrollment-code`, { csrf_token: t.admin.csrf }, { jar: t.admin.jar });
    expect(formRes.status).toBe(200);
    expect(await formRes.text()).toMatch(/value="tse_[A-Za-z0-9_-]{43}"/);
  });

  it("the admin page shows the code once without putting it in a URL", async () => {
    const t = await setup();
    const made = (await (await t.create("free")).json()) as { account_id: string };
    const res = await t.h.postForm(`/api/v1/admin/test-seats/${made.account_id}/enrollment-code`, { csrf_token: t.admin.csrf }, { jar: t.admin.jar });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("location")).toBeNull();
    // The page's own stricter policy survives the site-wide default.
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(await res.text()).toMatch(/value="tse_[A-Za-z0-9_-]{43}"/);
  });

  it("is single use, short-lived, replaced by a newer code, and only works with a proof from the key it binds", async () => {
    const t = await setup();
    const made = (await (await t.create("paid")).json()) as { account_id: string };
    const first = ((await (await t.code(made.account_id)).json()) as { enrollment_code: string }).enrollment_code;
    const second = ((await (await t.code(made.account_id)).json()) as { enrollment_code: string }).enrollment_code;
    const k = await deviceKey("bench-1");
    // The older code stopped working when the newer one was issued.
    expect((await t.enroll(k, first)).status).toBe(400);

    // No proof, a proof over another value, another key, a stale proof: refused, code kept.
    expect((await t.enroll(k, second, {})).status).toBe(401);
    expect((await t.enroll(k, second, await proof(t.h, k, "/api/v1/test-seats/enroll", "something else"))).status).toBe(401);
    const thief = await deviceKey("bench-1");
    expect((await t.enroll(k, second, await proof(t.h, thief, "/api/v1/test-seats/enroll", second))).status).toBe(401);
    expect((await t.enroll(k, second, await proof(t.h, k, "/api/v1/test-seats/enroll", second, { iat_ms: t.h.clock.now - 120_000 }))).status).toBe(401);
    const replayed = await proof(t.h, k, "/api/v1/test-seats/enroll", second);

    const ok = await t.enroll(k, second, replayed);
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as Record<string, any>;
    expect(body).toMatchObject({ status: "approved", seat_tier: "pro", tamma_ai_enabled: true, test_seat: true, brain_url: "https://brain.test" });
    expect(claimsOf(body.seat_jwt)).toMatchObject({ test_seat: true, seat_tier: "pro", cnf: { jkt: k.jkt }, sub: expect.any(String) });
    // The same proof again, and the same code again, are refused (the used code is
    // found first; a replay over a live code is covered below).
    expect((await t.enroll(k, second, replayed)).status).toBe(400);
    expect((await t.enroll(k, second)).status).toBe(400);

    // An expired code is refused too.
    const third = ((await (await t.code(made.account_id)).json()) as { enrollment_code: string }).enrollment_code;
    t.h.clock.now += ENROLLMENT_CODE_TTL_MS + 1;
    expect((await t.enroll(await deviceKey("bench-2"), third)).status).toBe(400);
  });

  it("a stranger's proof over a code that matches nothing writes nothing", async () => {
    const t = await setup();
    await t.enrolled();
    const k = await deviceKey("bench-9");
    const count = () => t.h.db.get<{ n: number }>("SELECT (SELECT COUNT(*) FROM device_proof_jtis) + (SELECT COUNT(*) FROM test_seat_events) AS n")!.n;
    const before = count();
    for (let i = 0; i < 5; i++) {
      expect((await t.enroll(k, `tse_${randomToken(32)}`)).status).toBe(400);
    }
    expect(count()).toBe(before);
  });

  it("a proof replayed after a refused enrolment is refused, and the code stays usable", async () => {
    const t = await setup();
    const first = await t.enrolled();
    t.h.clock.now += 1000;
    const fresh = await t.h.login(ADMIN);
    const issued = (await (
      await t.h.postJson(`/api/v1/admin/test-seats/${first.account_id}/enrollment-code`, {}, { jar: fresh.jar, csrf: fresh.csrf })
    ).json()) as { enrollment_code: string };
    // Same device id, another key: 409, the proof's jti is used, the code is not.
    const other = await deviceKey("bench-1");
    const p = await proof(t.h, other, "/api/v1/test-seats/enroll", issued.enrollment_code);
    expect((await t.enroll(other, issued.enrollment_code, p)).status).toBe(409);
    expect((await t.enroll(other, issued.enrollment_code, p)).status).toBe(401);
    expect((await t.enroll(await deviceKey("bench-3"), issued.enrollment_code)).status).toBe(200);
  });

  it("two devices racing with one code: exactly one wins", async () => {
    const t = await setup();
    const made = (await (await t.create("paid")).json()) as { account_id: string };
    const { enrollment_code } = (await (await t.code(made.account_id)).json()) as { enrollment_code: string };
    const keys = await Promise.all(["race-1", "race-2", "race-3"].map(deviceKey));
    const res = await Promise.all(keys.map((k) => t.enroll(k, enrollment_code)));
    expect(res.map((r) => r.status).sort()).toEqual([200, 400, 400]);
    expect(t.h.db.get("SELECT COUNT(*) AS n FROM desktop_devices WHERE account_id = ? AND revoked_at IS NULL", made.account_id)).toEqual({ n: 1 });
    expect(t.h.db.get("SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ? AND kind = 'enrolled'", made.account_id)).toEqual({ n: 1 });
  });

  it("a revocation landing mid-enrolment leaves no active device and issues nothing", async () => {
    for (const at of ["UPDATE test_seat_enrollment_codes SET used_at", "INSERT INTO desktop_devices"]) {
      const t = await setup();
      const made = (await (await t.create("paid")).json()) as { account_id: string };
      const { enrollment_code } = (await (await t.code(made.account_id)).json()) as { enrollment_code: string };
      // Revoke the seat right after the statement `at` runs.
      const db = t.h.db;
      const prepare = db.prepare.bind(db);
      db.prepare = (sql: string) => {
        const st = prepare(sql);
        if (!sql.includes(at)) return st;
        const revokeAfter = <T>(v: T) => {
          db.raw.prepare("UPDATE test_seats SET revoked_at = ? WHERE account_id = ?").run(t.h.clock.now, made.account_id);
          return v;
        };
        return {
          bind: (...a: unknown[]) => {
            const b = st.bind(...a);
            return { ...b, bind: b.bind.bind(b), first: async () => revokeAfter(await b.first()), run: async () => revokeAfter(await b.run()), all: b.all.bind(b) } as typeof b;
          },
        } as typeof st;
      };
      const res = await t.enroll(await deviceKey("bench-1"), enrollment_code);
      db.prepare = prepare;
      expect(res.status, at).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid_grant" });
      expect(t.h.db.get("SELECT COUNT(*) AS n FROM desktop_devices WHERE account_id = ? AND revoked_at IS NULL", made.account_id), at).toEqual({ n: 0 });
      expect(t.h.db.get("SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ? AND kind = 'enrolled'", made.account_id)).toEqual({ n: 0 });
    }
  });

  it("an optional per-client limiter answers 429 before any work", async () => {
    let allowed = 1;
    const keys: string[] = [];
    const t = await setup({
      TEST_SEAT_ENROLL_LIMITER: {
        limit: async ({ key }) => {
          keys.push(key);
          return { success: allowed-- > 0 };
        },
      },
    });
    const k = await deviceKey("bench-1");
    expect((await t.enroll(k, `tse_${randomToken(32)}`)).status).toBe(400);
    const limited = await t.enroll(k, `tse_${randomToken(32)}`);
    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ error: "slow_down" });
    expect(limited.headers.get("retry-after")).toBe("60");
    expect(keys).toHaveLength(2);
  });

  it("a new enrollment replaces the seat's previous device", async () => {
    const t = await setup();
    const first = await t.enrolled();
    t.h.clock.now += 1000;
    const fresh = await t.h.login(ADMIN);
    const issued = (await (
      await t.h.postJson(`/api/v1/admin/test-seats/${first.account_id}/enrollment-code`, {}, { jar: fresh.jar, csrf: fresh.csrf })
    ).json()) as { enrollment_code: string };
    const k2 = await deviceKey("bench-2");
    expect((await t.enroll(k2, issued.enrollment_code)).status).toBe(200);
    t.h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    expect((await t.refresh(first.key, first.body.refresh_token)).status).toBe(401);
    expect(t.brainCalls).toContain("/v1/devices/revoke");
  });
});

describe("test seats: refresh", () => {
  it("needs a proof from the device key and is rate-limited, without using up the value", async () => {
    const t = await setup();
    const s = await t.enrolled();
    // Too soon after enrolment: 429, value unused.
    const soon = await t.refresh(s.key, s.body.refresh_token);
    expect(soon.status).toBe(429);
    t.h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    // No proof: refused, value unused.
    const bare = await t.refresh(s.key, s.body.refresh_token, false);
    expect(bare.status).toBe(401);
    expect(await bare.json()).toEqual({ error: "invalid_proof" });

    const ok = await t.refresh(s.key, s.body.refresh_token);
    expect(ok.status).toBe(200);
    const next = (await ok.json()) as Record<string, any>;
    expect(claimsOf(next.seat_jwt).test_seat).toBe(true);
    expect(next.refresh_token).not.toBe(s.body.refresh_token);
  });

  it("a free test seat stays free with Tamma AI Lite enabled even in the beta program, and the owner can change the plan", async () => {
    const t = await setup({ BETA_PROGRAM: "on" });
    const ring = await getKeyring(t.h.env.SEAT_SIGNING_KEYS_JSON);
    const s = await t.enrolled("free");
    expect(s.body).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true, test_seat: true });
    const enrollClaims = await verifySeatJwt(s.body.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: t.h.clock.now });
    expect(enrollClaims).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true, test_seat: true });
    expect(t.h.db.get("SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?", s.account_id)).toEqual({
      seat_tier: "free",
      tamma_ai_enabled: 1,
    });

    // Existing production free test seats with legacy `accounts.tamma_ai_enabled = 0`
    // still refresh to `{ seat_tier: "free", tamma_ai_enabled: true, test_seat: true }`.
    t.h.db.raw.prepare("UPDATE accounts SET tamma_ai_enabled = 0 WHERE id = ?").run(s.account_id);
    t.h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    const freeRefreshed = (await (await t.refresh(s.key, s.body.refresh_token)).json()) as Record<string, any>;
    expect(freeRefreshed).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true });
    const freeRefreshClaims = await verifySeatJwt(freeRefreshed.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: t.h.clock.now });
    expect(freeRefreshClaims).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true, test_seat: true });

    // Switching to paid mints `{ seat_tier: "pro", tamma_ai_enabled: true, test_seat: true }`.
    const set = await t.h.postJson(`/api/v1/admin/test-seats/${s.account_id}/plan`, { plan: "paid" }, { jar: t.admin.jar, csrf: t.admin.csrf });
    expect(set.status).toBe(200);
    t.h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    const ok = (await (await t.refresh(s.key, freeRefreshed.refresh_token)).json()) as Record<string, any>;
    expect(ok).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });
    const paidClaims = await verifySeatJwt(ok.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: t.h.clock.now });
    expect(paidClaims).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true, test_seat: true });
  });

  it("a customer's refresh is unchanged: no proof needed and no test_seat claim", async () => {
    const t = await setup();
    const k = await deviceKey("laptop-1");
    const start = (await (await t.h.postJson("/api/v1/device/start", { device_id: k.deviceId, key_thumbprint: k.jkt })).json()) as any;
    const person = await t.h.login("customer@example.com");
    await t.h.postJson("/api/v1/device/approve", { user_code: start.user_code }, { jar: person.jar, csrf: person.csrf });
    t.h.clock.now += 6000;
    const polled = (await (
      await t.h.postJson("/api/v1/device/poll", { device_code: start.device_code, device_id: k.deviceId, key_thumbprint: k.jkt })
    ).json()) as any;
    expect(claimsOf(polled.seat_jwt).test_seat).toBeUndefined();
    const res = await t.refresh(k, polled.refresh_token, false);
    expect(res.status).toBe(200);
  });
});

describe("test seats: revocation", () => {
  it("stops every device, refresh value and code at once and tells tamma-brain", async () => {
    const t = await setup();
    const s = await t.enrolled();
    const pending = ((await (await t.code(s.account_id)).json()) as { enrollment_code: string }).enrollment_code;

    const res = await t.revoke(s.account_id);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ revoked: true, devices_revoked: 1, brain_notified: true });
    expect(t.brainCalls).toEqual(expect.arrayContaining(["/v1/devices/revoke", "/v1/seats/erase"]));

    t.h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    expect((await t.refresh(s.key, s.body.refresh_token)).status).toBe(401);
    expect((await t.enroll(await deviceKey("bench-9"), pending)).status).toBe(400);
    expect((await t.code(s.account_id)).status).toBe(404);
    expect((await t.h.postJson(`/api/v1/admin/test-seats/${s.account_id}/plan`, { plan: "free" }, { jar: t.admin.jar, csrf: t.admin.csrf })).status).toBe(404);
    // Device calls to this site stop too.
    const call = await t.h.request("/api/v1/action-levels", {
      headers: { authorization: `Bearer ${s.body.seat_jwt}`, ...(await proof(t.h, s.key, "/api/v1/action-levels", s.body.seat_jwt, { htm: "GET" })) },
    });
    expect(call.status).toBe(401);

    // Idempotent: revoking again re-sends the tamma-brain work.
    const again = await t.revoke(s.account_id);
    expect(await again.json()).toEqual({ revoked: true, devices_revoked: 0, brain_notified: true });
    const events = t.h.db.raw.prepare("SELECT kind FROM test_seat_events WHERE account_id = ? ORDER BY created_at").all(s.account_id) as Array<{ kind: string }>;
    expect(events.map((e) => e.kind)).toEqual(expect.arrayContaining(["created", "code_issued", "enrolled", "revoked"]));
  });

  it("when tamma-brain is down the revocation still holds here and the cron retries", async () => {
    const t = await setup();
    const s = await t.enrolled();
    for (const path of ["/v1/devices/revoke", "/v1/seats/erase"]) {
      t.h.mock.on(`https://brain.test${path}`, () => new Response("down", { status: 503 }));
    }
    const res = await t.revoke(s.account_id);
    expect(await res.json()).toMatchObject({ revoked: true, brain_notified: false });
    expect(t.h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", s.account_id)).toEqual({ n: 1 });
    t.h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    expect((await t.refresh(s.key, s.body.refresh_token)).status).toBe(401);
  });

  it("only a platform admin can revoke", async () => {
    const t = await setup();
    const s = await t.enrolled();
    const other = await t.h.login("someone@example.com");
    expect((await t.h.postJson(`/api/v1/admin/test-seats/${s.account_id}/revoke`, {}, { jar: other.jar, csrf: other.csrf })).status).toBe(403);
    expect((await t.h.postJson(`/api/v1/admin/test-seats/${s.account_id}/revoke`, {})).status).toBe(401);
  });
});
