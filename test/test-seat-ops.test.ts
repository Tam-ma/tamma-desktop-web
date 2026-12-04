import { createHash, webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  buildMakeTestSeatSql,
  buildRevokeSql,
  buildSetPlanSql,
  codeSha256HexToB64url,
  ENROLLMENT_CODE_TTL_MS,
  formatWorkflowActor,
  runMake,
  runRevoke,
  runSetPlan,
  sqlInt,
  sqlString,
  validateAccountId,
  validateCodeSha256,
  validateLabel,
  validatePlan,
  type D1Executor,
} from "../scripts/test-seat-ops.mjs";
import { b64urlDecode, b64urlEncode, b64urlJson, randomToken, sha256, sha256B64url, utf8 } from "../src/lib/crypto";
import { TEST_SEAT_REFRESH_MIN_INTERVAL_MS } from "../src/lib/test-seats";
import type { TestD1 } from "./helpers/d1";
import { createHarness, json, type Harness } from "./helpers/harness";

function sqliteExecutor(db: TestD1): D1Executor {
  return {
    async query(sql: string) {
      return db.raw.prepare(sql).all() as Array<Record<string, unknown>>;
    },
    async execFile(sql: string) {
      db.raw.exec("BEGIN");
      try {
        db.raw.exec(sql);
        db.raw.exec("COMMIT");
      } catch (e) {
        db.raw.exec("ROLLBACK");
        throw e;
      }
    },
  };
}

async function deviceKey(deviceId: string) {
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

let jtiSeq = 0;
async function makeProof(h: Harness, k: Awaited<ReturnType<typeof deviceKey>>, path: string, boundSecret: string) {
  const payload = b64urlJson({
    htm: "POST",
    htu: path,
    iat_ms: h.clock.now,
    jti: `opsjti${String(++jtiSeq).padStart(16, "0")}`,
    device_id: k.deviceId,
    ath: await sha256B64url(boundSecret),
  });
  return {
    "x-tamma-dpop": `${payload}.${await k.sign(payload)}`,
    "x-tamma-device-key": k.pubB64,
  };
}

function claimsOf(jwt: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlDecode(jwt.split(".")[1]!)!)) as Record<string, unknown>;
}

describe("test-seat-ops: validation and encoding", () => {
  it("converts lowercase 64-char hex SHA-256 to unpadded base64url matching sha256B64url(code)", async () => {
    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");
    expect(hex).toMatch(/^[0-9a-f]{64}$/);

    const converted = codeSha256HexToB64url(hex);
    expect(converted).toHaveLength(43);
    expect(converted).toBe(await sha256B64url(code));
  });

  it("rejects malformed code_sha256 values", () => {
    const valid = "0".repeat(64);
    expect(validateCodeSha256(valid)).toBe(valid);
    for (const bad of [
      "",
      "0".repeat(63),
      "0".repeat(65),
      "A".repeat(64),
      ` ${valid}`,
      `${valid}\n`,
      `${"0".repeat(63)}g`,
      `tse_${randomToken(32)}`,
      null,
      undefined,
      123,
    ]) {
      expect(() => validateCodeSha256(bad), String(bad)).toThrow();
      expect(() => codeSha256HexToB64url(bad), String(bad)).toThrow();
    }
  });

  it("validates labels fail-closed (trimmed, 1..64 chars, no control or bidi chars)", () => {
    expect(validateLabel("  bench-mac-1  ")).toBe("bench-mac-1");
    expect(validateLabel("x".repeat(64))).toBe("x".repeat(64));
    expect(validateLabel("O'Brien bench; #1")).toBe("O'Brien bench; #1");
    for (const bad of [
      "",
      "   ",
      "x".repeat(65),
      "bad\nline",
      "bad\rline",
      "bad\tchar",
      "bad\u0000nul",
      "bad\u007fdel",
      "bad\u0085c1",
      "bad\u202ebidi",
      "bad\u200bzwsp",
      null,
      undefined,
    ]) {
      expect(() => validateLabel(bad), String(bad)).toThrow();
    }
  });

  it("validates plan, account_id, workflow actor, and SQL literal formatters", () => {
    expect(validatePlan("free")).toBe("free");
    expect(validatePlan("paid")).toBe("paid");
    for (const bad of ["pro", "PAID", "free ", "", null, undefined]) {
      expect(() => validatePlan(bad)).toThrow();
    }

    expect(validateAccountId("acct_0123456789abcdef0123456789abcdef")).toBe("acct_0123456789abcdef0123456789abcdef");
    for (const bad of ["", "acct' OR 1=1--", "acct; DROP TABLE users;", "acct space", "x".repeat(129), null]) {
      expect(() => validateAccountId(bad)).toThrow();
    }

    expect(formatWorkflowActor("octocat")).toBe("workflow:octocat");
    expect(formatWorkflowActor("github-actions[bot]")).toBe("workflow:github-actionsbot");
    expect(formatWorkflowActor("'; DROP TABLE users;")).toBe("workflow:DROPTABLEusers");
    expect(formatWorkflowActor("")).toBe("workflow:unknown");
    expect(formatWorkflowActor(undefined)).toBe("workflow:unknown");

    expect(sqlString("a'b''c")).toBe("'a''b''''c'");
    expect(() => sqlString("bad\0nul")).toThrow();
    expect(sqlInt(42)).toBe("42");
    expect(() => sqlInt(Number.NaN)).toThrow();
    expect(() => sqlInt(1.5)).toThrow();
  });
});

describe("test-seat-ops: end-to-end with TestD1 and Worker routes", () => {
  it("make creates a paid test seat that enrolls end-to-end via POST /api/v1/test-seats/enroll", async () => {
    const h = await createHarness({ ADMIN_EMAILS: "owner@example.com", BETA_PROGRAM: "on" });
    const exec = sqliteExecutor(h.db);

    const code = `tse_${randomToken(32)}`;
    const codeSha256Hex = createHash("sha256").update(code, "utf8").digest("hex");

    const made = await runMake(
      { label: "bench-ci-paid", plan: "paid", codeSha256Hex, actor: "mahmoud", now: h.clock.now },
      exec,
    );
    expect(made).toMatchObject({
      action: "make",
      label: "bench-ci-paid",
      plan: "paid",
      seat_tier: "pro",
      tamma_ai_enabled: true,
      expires_at_ms: h.clock.now + ENROLLMENT_CODE_TTL_MS,
    });
    expect(made.account_id).toMatch(/^acct_[0-9a-f]{32}$/);
    expect(made.seat_id).toMatch(/^usr_[0-9a-f]{32}$/);

    // Verify D1 rows match createTestSeat + issueEnrollmentCode exactly.
    const user = h.db.get<{ email: string; email_verified_at: number | null; display_name: string }>(
      "SELECT email, email_verified_at, display_name FROM users WHERE id = ?",
      made.seat_id,
    )!;
    expect(user).toEqual({
      email: `${made.seat_id}@test-seat.invalid`,
      email_verified_at: null,
      display_name: "bench-ci-paid",
    });
    expect(h.db.get("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = ?", made.seat_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?", made.account_id)).toEqual({
      seat_tier: "pro",
      tamma_ai_enabled: 1,
    });
    expect(h.db.get("SELECT created_by, revoked_at FROM test_seats WHERE account_id = ?", made.account_id)).toEqual({
      created_by: "workflow:mahmoud",
      revoked_at: null,
    });
    const events = h.db.raw
      .prepare("SELECT kind, actor_user_id, detail FROM test_seat_events WHERE account_id = ? ORDER BY rowid")
      .all(made.account_id);
    expect(events).toEqual([
      { kind: "created", actor_user_id: "workflow:mahmoud", detail: "paid" },
      { kind: "code_issued", actor_user_id: "workflow:mahmoud", detail: null },
    ]);

    // Real enrollment through the Worker endpoint using the plaintext code generated locally.
    const k = await deviceKey("bench-runner-1");
    const enrollRes = await h.postJson(
      "/api/v1/test-seats/enroll",
      { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
    );
    expect(enrollRes.status).toBe(200);
    const enrolled = (await enrollRes.json()) as Record<string, any>;
    expect(enrolled).toMatchObject({
      status: "approved",
      seat_tier: "pro",
      tamma_ai_enabled: true,
      test_seat: true,
      brain_url: "https://brain.test",
    });
    expect(claimsOf(enrolled.seat_jwt)).toMatchObject({
      sub: made.seat_id,
      tid: made.account_id,
      seat_tier: "pro",
      tamma_ai_enabled: true,
      test_seat: true,
      cnf: { jkt: k.jkt },
    });

    // Code is single-use: second enroll attempt fails.
    const replay = await h.postJson(
      "/api/v1/test-seats/enroll",
      { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
    );
    expect(replay.status).toBe(400);

    // Excluded from customer counts, visible in /api/v1/admin/test-seats.
    const admin = await h.login("owner@example.com");
    const analytics = (await (await h.request("/api/v1/admin/analytics", { jar: admin.jar })).json()) as Record<string, any>;
    expect(analytics.d1.totalAccounts).toBe(1); // only the admin
    expect(analytics.d1.activeDevices).toBe(0);
    const list = (await (await h.request("/api/v1/admin/test-seats", { jar: admin.jar })).json()) as { test_seats: any[] };
    expect(list.test_seats).toHaveLength(1);
    expect(list.test_seats[0]).toMatchObject({ account_id: made.account_id, seat_id: made.seat_id, plan: "paid", active_devices: 1 });
  });

  it("make creates a free test seat that stays free even with BETA_PROGRAM=on", async () => {
    const h = await createHarness({ BETA_PROGRAM: "on" });
    const exec = sqliteExecutor(h.db);
    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");

    const made = await runMake({ label: "bench-free", plan: "free", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, exec);
    expect(made).toMatchObject({ plan: "free", seat_tier: "free", tamma_ai_enabled: false });

    const k = await deviceKey("bench-free-1");
    const res = await h.postJson(
      "/api/v1/test-seats/enroll",
      { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, any>;
    expect(body).toMatchObject({ seat_tier: "free", tamma_ai_enabled: false, test_seat: true });
  });

  it("safely escapes SQL injection payloads in label and rolls back atomically on duplicate code_sha256", async () => {
    const h = await createHarness();
    const exec = sqliteExecutor(h.db);
    const hostileLabel = "bench '; DROP TABLE test_seats; --";
    const hex = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");

    const made = await runMake({ label: hostileLabel, plan: "paid", codeSha256Hex: hex, actor: "octocat", now: h.clock.now }, exec);
    expect(h.db.get<{ label: string }>("SELECT label FROM test_seats WHERE account_id = ?", made.account_id)).toEqual({
      label: hostileLabel,
    });
    expect(h.db.get<{ display_name: string }>("SELECT display_name FROM users WHERE id = ?", made.seat_id)).toEqual({
      display_name: hostileLabel,
    });

    // Reusing the exact same code_sha256 hits PRIMARY KEY constraint and rolls back all inserts.
    const usersBefore = h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n;
    const accountsBefore = h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM accounts")!.n;
    await expect(
      runMake({ label: "second-seat", plan: "paid", codeSha256Hex: hex, actor: "octocat", now: h.clock.now }, exec),
    ).rejects.toThrow();
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(usersBefore);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM accounts")!.n).toBe(accountsBefore);
  });

  it("set-plan updates a live seat, affects next device refresh, and rejects missing or revoked seats", async () => {
    const h = await createHarness({ BETA_PROGRAM: "on" });
    const exec = sqliteExecutor(h.db);
    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");

    const made = await runMake({ label: "bench-plan", plan: "free", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, exec);
    const k = await deviceKey("bench-plan-1");
    const enrolled = (await (
      await h.postJson(
        "/api/v1/test-seats/enroll",
        { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
        { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
      )
    ).json()) as Record<string, any>;
    expect(enrolled).toMatchObject({ seat_tier: "free", tamma_ai_enabled: false });

    // Upgrade via set-plan
    const updated = await runSetPlan({ accountId: made.account_id, plan: "paid", actor: "ops", now: h.clock.now + 1000 }, exec);
    expect(updated).toEqual({
      action: "set-plan",
      account_id: made.account_id,
      seat_id: made.seat_id,
      plan: "paid",
      seat_tier: "pro",
      tamma_ai_enabled: true,
    });

    h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    const refreshed = await h.postJson(
      "/api/v1/token/refresh",
      { refresh_token: enrolled.refresh_token, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/token/refresh", enrolled.refresh_token) },
    );
    expect(refreshed.status).toBe(200);
    expect(await refreshed.json()).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });

    // Unknown account fails closed.
    await expect(runSetPlan({ accountId: "acct_doesnotexist", plan: "free", actor: "ops" }, exec)).rejects.toThrow(/not found/i);

    // Revoked seat fails closed on set-plan.
    await runRevoke({ accountId: made.account_id, actor: "ops", now: h.clock.now }, exec, h.mock.fetch);
    await expect(runSetPlan({ accountId: made.account_id, plan: "free", actor: "ops" }, exec)).rejects.toThrow(/already revoked/i);
  });

  it("revoke stops devices/codes/sessions, notifies tamma-brain, and clears erasure_jobs when logged", async () => {
    const h = await createHarness();
    const exec = sqliteExecutor(h.db);
    const brainCalls: Array<{ path: string; body: unknown }> = [];
    h.mock.on("https://brain.test/v1/devices/revoke", async (u, init) => {
      brainCalls.push({ path: u.pathname, body: JSON.parse(String(init?.body ?? "{}")) });
      return json({ revoked: true });
    });
    h.mock.on("https://brain.test/v1/seats/erase", async (u, init) => {
      brainCalls.push({ path: u.pathname, body: JSON.parse(String(init?.body ?? "{}")) });
      return json({ erased: true, logged: true });
    });

    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");
    const made = await runMake({ label: "bench-revoke", plan: "paid", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, exec);
    const k = await deviceKey("bench-rev-1");
    const enrolled = (await (
      await h.postJson(
        "/api/v1/test-seats/enroll",
        { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
        { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
      )
    ).json()) as Record<string, any>;

    // Insert a stray unused code and session row to verify revoke clears them all.
    h.db.raw
      .prepare("INSERT INTO test_seat_enrollment_codes (code_hash, account_id, created_by, expires_at, created_at) VALUES ('unused', ?, 'ci', ?, ?)")
      .run(made.account_id, h.clock.now + 60_000, h.clock.now);
    h.db.raw
      .prepare("INSERT INTO sessions (id_hash, user_id, account_id, csrf_token, expires_at, created_at) VALUES ('s1', ?, ?, 'c', ?, ?)")
      .run(made.seat_id, made.account_id, h.clock.now + 60_000, h.clock.now);

    const res = await runRevoke(
      {
        accountId: made.account_id,
        actor: "ops",
        now: h.clock.now + 500,
        brainUrl: "https://brain.test",
        brainToken: "brain-admin-test",
      },
      exec,
      h.mock.fetch,
    );
    expect(res).toEqual({
      action: "revoke",
      account_id: made.account_id,
      seat_id: made.seat_id,
      revoked: true,
      devices_revoked: 1,
      brain_notified: true,
    });
    expect(brainCalls).toEqual([
      { path: "/v1/devices/revoke", body: { device_id: "bench-rev-1", tenant_id: made.account_id, seat_id: made.seat_id } },
      { path: "/v1/seats/erase", body: { tenant_id: made.account_id, seat_id: made.seat_id } },
    ]);

    expect(h.db.get("SELECT COUNT(*) AS n FROM test_seat_enrollment_codes WHERE account_id = ?", made.account_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM sessions WHERE account_id = ?", made.account_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", made.account_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT refresh_token_hash FROM desktop_devices WHERE account_id = ?", made.account_id)).toEqual({
      refresh_token_hash: null,
    });

    // Refresh now fails.
    h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    const refreshAfter = await h.postJson(
      "/api/v1/token/refresh",
      { refresh_token: enrolled.refresh_token, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/token/refresh", enrolled.refresh_token) },
    );
    expect(refreshAfter.status).toBe(401);

    // Idempotent second revoke: 0 newly revoked devices, still succeeds.
    const again = await runRevoke(
      {
        accountId: made.account_id,
        actor: "ops",
        now: h.clock.now + 1000,
        brainUrl: "https://brain.test",
        brainToken: "brain-admin-test",
      },
      exec,
      h.mock.fetch,
    );
    expect(again).toMatchObject({ revoked: true, devices_revoked: 0, brain_notified: true });
  });

  it("revoke keeps erasure_jobs queued when tamma-brain is unreachable or omits logged:true", async () => {
    const h = await createHarness();
    const exec = sqliteExecutor(h.db);
    h.mock.on("https://brain.test/v1/seats/erase", () => json({ erased: true })); // missing logged: true

    const hex = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const made = await runMake({ label: "bench-brain-down", plan: "paid", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, exec);

    const res = await runRevoke(
      {
        accountId: made.account_id,
        actor: "ops",
        now: h.clock.now + 100,
        brainUrl: "https://brain.test",
        brainToken: "brain-admin-test",
      },
      exec,
      h.mock.fetch,
    );
    expect(res).toMatchObject({ revoked: true, brain_notified: false, brain_reason: "not_logged" });
    expect(h.db.get("SELECT attempts, last_error FROM erasure_jobs WHERE tenant_id = ?", made.account_id)).toEqual({
      attempts: 1,
      last_error: "brain",
    });

    // Unknown account fails closed.
    await expect(runRevoke({ accountId: "acct_missing", actor: "ops" }, exec, h.mock.fetch)).rejects.toThrow(/not found/i);
  });

  it("revoke handles unconfigured and misconfigured tamma-brain settings", async () => {
    const h = await createHarness();
    const exec = sqliteExecutor(h.db);

    const hex1 = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const s1 = await runMake({ label: "bench-no-brain", plan: "free", codeSha256Hex: hex1, actor: "ci", now: h.clock.now }, exec);
    const r1 = await runRevoke({ accountId: s1.account_id, actor: "ops", now: h.clock.now + 10 }, exec, h.mock.fetch);
    expect(r1).toMatchObject({ revoked: true, brain_notified: true, brain_reason: "unconfigured" });
    expect(h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", s1.account_id)).toEqual({ n: 0 });

    const hex2 = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const s2 = await runMake({ label: "bench-half-brain", plan: "free", codeSha256Hex: hex2, actor: "ci", now: h.clock.now }, exec);
    const r2 = await runRevoke(
      { accountId: s2.account_id, actor: "ops", now: h.clock.now + 20, brainUrl: "https://brain.test" },
      exec,
      h.mock.fetch,
    );
    expect(r2).toMatchObject({ revoked: true, brain_notified: false, brain_reason: "misconfigured" });
    expect(h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", s2.account_id)).toEqual({ n: 1 });
  });

  it("SQL builders never include BEGIN/COMMIT (D1 --file manages the transaction)", () => {
    const hex = "a".repeat(64);
    const makeSql = buildMakeTestSeatSql({ label: "bench", plan: "paid", codeSha256Hex: hex, actor: "a", now: 1 }).sql;
    const planSql = buildSetPlanSql({ accountId: "acct_1", plan: "free", actor: "a", now: 1 }).sql;
    const revSql = buildRevokeSql({ accountId: "acct_1", seatId: "usr_1", deviceIds: ["dev-1"], actor: "a", now: 1 }).sql;
    for (const s of [makeSql, planSql, revSql]) {
      expect(s).not.toMatch(/\bBEGIN\b/i);
      expect(s).not.toMatch(/\bCOMMIT\b/i);
    }
  });
});
