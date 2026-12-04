import { createHash, webcrypto } from "node:crypto";
import type { SQLInputValue } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  codeSha256HexToB64url,
  createCloudflareD1Client,
  ENROLLMENT_CODE_TTL_MS,
  formatWorkflowActor,
  resolveD1DatabaseUuid,
  runMake,
  runRevoke,
  runSetPlan,
  stringifyParams,
  validateAccountId,
  validateCodeSha256,
  validateLabel,
  validatePlan,
} from "../scripts/test-seat-ops.mjs";
import { b64urlDecode, b64urlEncode, b64urlJson, randomToken, sha256, sha256B64url, utf8 } from "../src/lib/crypto";
import { TEST_SEAT_REFRESH_MIN_INTERVAL_MS } from "../src/lib/test-seats";
import type { TestD1 } from "./helpers/d1";
import { createHarness, json, type Harness } from "./helpers/harness";

const CF_ACCOUNT = "0123456789abcdef0123456789abcdef";
const CF_TOKEN = "cf-test-token";
const DB_UUID = "11111111-2222-3333-4444-555555555555";

interface RecordedD1Request {
  url: string;
  body: { sql?: string; params?: unknown[]; batch?: Array<{ sql: string; params?: unknown[] }> };
}

/**
 * In-memory Cloudflare D1 REST `/query` transport backed by real `TestD1` (`node:sqlite`).
 * Enforces D1 REST OpenAPI rules (`params: string[]`) and atomic transactional `{ batch: [...] }`.
 */
function createSqliteD1HttpClient(
  db: TestD1,
  opts: { failOnSql?: (sql: string, idx: number) => boolean } = {},
) {
  const requests: RecordedD1Request[] = [];

  const runOne = (sql: string, params: unknown[], idx: number) => {
    for (const p of params) {
      if (typeof p !== "string") {
        throw new Error(`D1 REST /query param must be string, got ${typeof p}`);
      }
    }
    if (opts.failOnSql?.(sql, idx)) {
      throw new Error("simulated D1 statement failure");
    }
    const stmt = db.raw.prepare(sql);
    const args = params as SQLInputValue[];
    if (/^\s*SELECT\b/i.test(sql)) {
      return {
        success: true,
        results: stmt.all(...args) as Array<Record<string, unknown>>,
        meta: { changes: 0 },
      };
    }
    const r = stmt.run(...args);
    return {
      success: true,
      results: [],
      meta: { changes: Number(r.changes) },
    };
  };

  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as RecordedD1Request["body"];
    requests.push({ url: String(input), body });

    if (Array.isArray(body.batch)) {
      const out = [];
      db.raw.exec("BEGIN");
      try {
        for (let i = 0; i < body.batch.length; i++) {
          const item = body.batch[i]!;
          out.push(runOne(item.sql, item.params ?? [], i));
        }
        db.raw.exec("COMMIT");
      } catch {
        db.raw.exec("ROLLBACK");
        return json({ success: false, errors: [{ code: 7500, message: "batch rolled back" }], result: [] }, 400);
      }
      return json({ success: true, errors: [], result: out });
    }

    try {
      const single = runOne(body.sql ?? "", body.params ?? [], 0);
      return json({ success: true, errors: [], result: [single] });
    } catch {
      return json({ success: false, errors: [{ code: 7500, message: "query failed" }], result: [] }, 400);
    }
  }) as typeof fetch;

  const client = createCloudflareD1Client({
    cfAccountId: CF_ACCOUNT,
    cfApiToken: CF_TOKEN,
    databaseUuid: DB_UUID,
    fetchImpl,
  });

  return { client, requests };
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

  it("validates plan, account_id, workflow actor, and D1 string params", () => {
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

    expect(stringifyParams(["abc", 0, 1764850000000])).toEqual(["abc", "0", "1764850000000"]);
    expect(() => stringifyParams([null])).toThrow();
    expect(() => stringifyParams([undefined])).toThrow();
    expect(() => stringifyParams([1.5])).toThrow();
  });
});

describe("test-seat-ops: Cloudflare D1 REST HTTP API client", () => {
  it("resolves D1 database UUID via REST list API and fails closed when missing or on error", async () => {
    const calls: Array<{ url: string; auth: string | null }> = [];
    const fetchOk = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(input), auth: new Headers(init?.headers).get("authorization") });
      return json({
        success: true,
        result: [
          { name: "other-db", uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
          { name: "tamma-desktop-web", uuid: DB_UUID },
        ],
      });
    }) as typeof fetch;

    const uuid = await resolveD1DatabaseUuid({ cfAccountId: CF_ACCOUNT, cfApiToken: CF_TOKEN, fetchImpl: fetchOk });
    expect(uuid).toBe(DB_UUID);
    expect(calls).toEqual([
      {
        url: `https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT}/d1/database?name=tamma-desktop-web`,
        auth: `Bearer ${CF_TOKEN}`,
      },
    ]);

    const fetchMissing = (async () => json({ success: true, result: [] })) as typeof fetch;
    await expect(resolveD1DatabaseUuid({ cfAccountId: CF_ACCOUNT, cfApiToken: CF_TOKEN, fetchImpl: fetchMissing })).rejects.toThrow(
      /not found/i,
    );

    const fetchErr = (async () => new Response("forbidden", { status: 403 })) as typeof fetch;
    await expect(resolveD1DatabaseUuid({ cfAccountId: CF_ACCOUNT, cfApiToken: CF_TOKEN, fetchImpl: fetchErr })).rejects.toThrow(
      /HTTP 403/,
    );
  });

  it("sends ONE transactional { batch } POST with string params on set-plan and fails closed when concurrent revoke yields meta.changes === 0", async () => {
    const sent: RecordedD1Request[] = [];
    const fetchMock = (async (input: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as RecordedD1Request["body"];
      sent.push({ url: String(input), body });
      return json({
        success: true,
        result: [
          { success: true, results: [], meta: { changes: 0 } },
          { success: true, results: [], meta: { changes: 0 } },
          { success: true, results: [], meta: { changes: 0 } },
          { success: true, results: [], meta: { changes: 0 } },
        ],
      });
    }) as typeof fetch;

    const client = createCloudflareD1Client({
      cfAccountId: CF_ACCOUNT,
      cfApiToken: CF_TOKEN,
      databaseUuid: DB_UUID,
      fetchImpl: fetchMock,
    });

    await expect(runSetPlan({ accountId: "acct_race", plan: "free", actor: "ops", now: 1_000 }, client)).rejects.toThrow(
      /not found or already revoked/i,
    );
    expect(sent).toHaveLength(1);
    expect(sent[0]!.url).toBe(`https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT}/d1/database/${DB_UUID}/query`);
    expect(Array.isArray(sent[0]!.body.batch)).toBe(true);
    expect(sent[0]!.body.batch).toHaveLength(4);
    for (const stmt of sent[0]!.body.batch!) {
      for (const p of stmt.params ?? []) {
        expect(typeof p).toBe("string");
      }
    }
  });

  it("fails closed when D1 /query returns HTTP error or statement failure", async () => {
    const httpErr = createCloudflareD1Client({
      cfAccountId: CF_ACCOUNT,
      cfApiToken: CF_TOKEN,
      databaseUuid: DB_UUID,
      fetchImpl: (async () => new Response("boom", { status: 500 })) as typeof fetch,
    });
    await expect(httpErr.query("SELECT 1")).rejects.toThrow(/HTTP 500/);

    const stmtErr = createCloudflareD1Client({
      cfAccountId: CF_ACCOUNT,
      cfApiToken: CF_TOKEN,
      databaseUuid: DB_UUID,
      fetchImpl: (async () => json({ success: true, result: [{ success: false }] })) as typeof fetch,
    });
    await expect(stmtErr.batch([{ sql: "SELECT 1" }])).rejects.toThrow(/statement failed/i);
  });
});

describe("test-seat-ops: atomic D1 batch end-to-end with TestD1 and Worker routes", () => {
  it("make issues ONE atomic { batch } with string params, stores integer columns natively, and enrolls end-to-end", async () => {
    const h = await createHarness({ ADMIN_EMAILS: "owner@example.com", BETA_PROGRAM: "on" });
    const { client, requests } = createSqliteD1HttpClient(h.db);

    const code = `tse_${randomToken(32)}`;
    const codeSha256Hex = createHash("sha256").update(code, "utf8").digest("hex");

    const made = await runMake(
      { label: "bench-ci-paid", plan: "paid", codeSha256Hex, actor: "mahmoud", now: h.clock.now },
      client,
    );
    expect(made).toMatchObject({
      action: "make",
      plan: "paid",
      seat_tier: "pro",
      tamma_ai_enabled: true,
      expires_at_ms: h.clock.now + ENROLLMENT_CODE_TTL_MS,
    });
    expect(made.account_id).toMatch(/^acct_[0-9a-f]{32}$/);
    expect(made.seat_id).toMatch(/^usr_[0-9a-f]{32}$/);
    expect("label" in made).toBe(false);

    // Exactly ONE HTTP POST with transactional `{ batch: [6 statements] }` and all string params.
    expect(requests).toHaveLength(1);
    expect(requests[0]!.body.batch).toHaveLength(6);
    for (const stmt of requests[0]!.body.batch!) {
      for (const p of stmt.params ?? []) {
        expect(typeof p).toBe("string");
      }
    }

    // Verify SQLite INTEGER affinity stored actual integers, not text.
    const acctRow = h.db.get<{ seat_tier: string; tamma_ai_enabled: unknown; created_at: unknown }>(
      "SELECT seat_tier, tamma_ai_enabled, created_at FROM accounts WHERE id = ?",
      made.account_id,
    )!;
    expect(acctRow).toEqual({ seat_tier: "pro", tamma_ai_enabled: 1, created_at: h.clock.now });
    expect(typeof acctRow.tamma_ai_enabled).toBe("number");
    expect(typeof acctRow.created_at).toBe("number");

    const codeRow = h.db.get<{ expires_at: unknown; created_at: unknown }>(
      "SELECT expires_at, created_at FROM test_seat_enrollment_codes WHERE account_id = ?",
      made.account_id,
    )!;
    expect(typeof codeRow.expires_at).toBe("number");
    expect(codeRow.expires_at).toBe(h.clock.now + ENROLLMENT_CODE_TTL_MS);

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

    // Real enrollment through the Worker endpoint using the locally generated plaintext code.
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
    expect(analytics.d1.totalAccounts).toBe(1);
    expect(analytics.d1.activeDevices).toBe(0);
    const list = (await (await h.request("/api/v1/admin/test-seats", { jar: admin.jar })).json()) as { test_seats: any[] };
    expect(list.test_seats).toHaveLength(1);
    expect(list.test_seats[0]).toMatchObject({ account_id: made.account_id, seat_id: made.seat_id, plan: "paid", active_devices: 1 });
  });

  it("make creates a free test seat that stays free with Tamma AI Lite enabled even with BETA_PROGRAM=on", async () => {
    const h = await createHarness({ BETA_PROGRAM: "on" });
    const { client } = createSqliteD1HttpClient(h.db);
    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");

    const made = await runMake({ label: "bench-free", plan: "free", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, client);
    expect(made).toMatchObject({ plan: "free", seat_tier: "free", tamma_ai_enabled: true });
    expect(h.db.get("SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?", made.account_id)).toEqual({
      seat_tier: "free",
      tamma_ai_enabled: 1,
    });
    expect(h.db.get("SELECT plan FROM test_seats WHERE account_id = ?", made.account_id)).toEqual({ plan: "free" });

    const k = await deviceKey("bench-free-1");
    const res = await h.postJson(
      "/api/v1/test-seats/enroll",
      { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, any>;
    expect(body).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true, test_seat: true });
    expect(claimsOf(body.seat_jwt)).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true, test_seat: true });
  });

  it("make rolls back the entire batch if the last audit-event insert fails, allowing clean retry with the same digest", async () => {
    const h = await createHarness();
    let failLastEvent = true;
    const { client } = createSqliteD1HttpClient(h.db, {
      failOnSql: (sql) => failLastEvent && sql.includes("'code_issued'"),
    });

    const hostileLabel = "bench '; DROP TABLE test_seats; --";
    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");

    // Failing on the final statement must leave zero rows in ANY table.
    await expect(
      runMake({ label: hostileLabel, plan: "paid", codeSha256Hex: hex, actor: "octocat", now: h.clock.now }, client),
    ).rejects.toThrow();
    expect(h.db.get("SELECT COUNT(*) AS n FROM users")).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM accounts")).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM test_seats")).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM test_seat_enrollment_codes")).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM test_seat_events")).toEqual({ n: 0 });

    // Retrying with the exact same digest now succeeds cleanly and preserves hostileLabel literally.
    failLastEvent = false;
    const made = await runMake({ label: hostileLabel, plan: "paid", codeSha256Hex: hex, actor: "octocat", now: h.clock.now }, client);
    expect(h.db.get<{ label: string }>("SELECT label FROM test_seats WHERE account_id = ?", made.account_id)).toEqual({
      label: hostileLabel,
    });

    // Reusing the same digest again hits PK constraint and rolls back everything.
    await expect(
      runMake({ label: "duplicate-digest", plan: "paid", codeSha256Hex: hex, actor: "octocat", now: h.clock.now }, client),
    ).rejects.toThrow();
    expect(h.db.get("SELECT COUNT(*) AS n FROM users")).toEqual({ n: 1 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM accounts")).toEqual({ n: 1 });
  });

  it("set-plan runs ONE atomic batch, serializes concurrent dispatches consistently, and rejects missing/revoked seats", async () => {
    const h = await createHarness({ BETA_PROGRAM: "on" });
    const { client, requests } = createSqliteD1HttpClient(h.db);
    const code = `tse_${randomToken(32)}`;
    const hex = createHash("sha256").update(code, "utf8").digest("hex");

    const made = await runMake({ label: "bench-plan", plan: "free", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, client);
    const k = await deviceKey("bench-plan-1");
    const enrolled = (await (
      await h.postJson(
        "/api/v1/test-seats/enroll",
        { enrollment_code: code, device_id: k.deviceId, key_thumbprint: k.jkt },
        { headers: await makeProof(h, k, "/api/v1/test-seats/enroll", code) },
      )
    ).json()) as Record<string, any>;
    expect(enrolled).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true });

    // Concurrent set-plan dispatches serialize atomically: test_seats and accounts never disagree.
    requests.length = 0;
    const [rA, rB] = await Promise.all([
      runSetPlan({ accountId: made.account_id, plan: "free", actor: "ops-a", now: h.clock.now + 1000 }, client),
      runSetPlan({ accountId: made.account_id, plan: "paid", actor: "ops-b", now: h.clock.now + 1001 }, client),
    ]);
    expect(requests).toHaveLength(2);
    for (const req of requests) {
      expect(req.body.batch).toHaveLength(4);
      for (const stmt of req.body.batch!) {
        for (const p of stmt.params ?? []) expect(typeof p).toBe("string");
      }
    }
    expect(rA.plan).toBe("free");
    expect(rB.plan).toBe("paid");

    const tsRow = h.db.get<{ plan: string }>("SELECT plan FROM test_seats WHERE account_id = ?", made.account_id)!;
    const acRow = h.db.get<{ seat_tier: string; tamma_ai_enabled: number }>(
      "SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?",
      made.account_id,
    )!;
    const expectedTier = tsRow.plan === "paid" ? "pro" : "free";
    expect(acRow).toEqual({ seat_tier: expectedTier, tamma_ai_enabled: 1 });

    // Explicitly set to paid and confirm device refresh observes it.
    const setPaid = await runSetPlan({ accountId: made.account_id, plan: "paid", actor: "ops", now: h.clock.now + 2000 }, client);
    expect(setPaid).toMatchObject({ plan: "paid", seat_tier: "pro", tamma_ai_enabled: true });
    h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    const refreshed = await h.postJson(
      "/api/v1/token/refresh",
      { refresh_token: enrolled.refresh_token, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/token/refresh", enrolled.refresh_token) },
    );
    expect(refreshed.status).toBe(200);
    const paidBody = (await refreshed.json()) as Record<string, any>;
    expect(paidBody).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });

    // Explicitly set back to free and confirm D1 stores seat_tier='free', tamma_ai_enabled=1 and refresh mints Lite.
    const setFree = await runSetPlan({ accountId: made.account_id, plan: "free", actor: "ops", now: h.clock.now + 3000 }, client);
    expect(setFree).toMatchObject({ plan: "free", seat_tier: "free", tamma_ai_enabled: true });
    expect(h.db.get("SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?", made.account_id)).toEqual({
      seat_tier: "free",
      tamma_ai_enabled: 1,
    });
    expect(h.db.get("SELECT plan FROM test_seats WHERE account_id = ?", made.account_id)).toEqual({ plan: "free" });
    h.clock.now += TEST_SEAT_REFRESH_MIN_INTERVAL_MS;
    const refreshedFree = await h.postJson(
      "/api/v1/token/refresh",
      { refresh_token: paidBody.refresh_token, device_id: k.deviceId, key_thumbprint: k.jkt },
      { headers: await makeProof(h, k, "/api/v1/token/refresh", paidBody.refresh_token) },
    );
    expect(refreshedFree.status).toBe(200);
    const freeBody = (await refreshedFree.json()) as Record<string, any>;
    expect(freeBody).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true });
    expect(claimsOf(freeBody.seat_jwt)).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true, test_seat: true });

    // Unknown account fails closed without writing events.
    const eventsBefore = h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM test_seat_events")!.n;
    await expect(runSetPlan({ accountId: "acct_doesnotexist", plan: "free", actor: "ops" }, client)).rejects.toThrow(
      /not found or already revoked/i,
    );
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM test_seat_events")!.n).toBe(eventsBefore);

    // Revoked seat fails closed on set-plan.
    await runRevoke({ accountId: made.account_id, actor: "ops", now: h.clock.now }, client, h.mock.fetch);
    await expect(runSetPlan({ accountId: made.account_id, plan: "free", actor: "ops" }, client)).rejects.toThrow(
      /not found or already revoked/i,
    );
  });

  it("revoke executes ONE atomic mutating batch before notifying tamma-brain, and rolls back if the batch fails", async () => {
    const h = await createHarness();
    let failRevokeEvent = true;
    const { client, requests } = createSqliteD1HttpClient(h.db, {
      failOnSql: (sql) => failRevokeEvent && sql.includes("'revoked'"),
    });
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
    const made = await runMake({ label: "bench-revoke", plan: "paid", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, client);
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

    // Failure on last statement in revoke batch rolls back everything and never calls Brain.
    await expect(
      runRevoke(
        {
          accountId: made.account_id,
          actor: "ops",
          now: h.clock.now + 400,
          brainUrl: "https://brain.test",
          brainToken: "brain-admin-test",
        },
        client,
        h.mock.fetch,
      ),
    ).rejects.toThrow();
    expect(brainCalls).toHaveLength(0);
    expect(h.db.get("SELECT revoked_at FROM test_seats WHERE account_id = ?", made.account_id)).toEqual({ revoked_at: null });
    expect(h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", made.account_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM desktop_devices WHERE account_id = ? AND revoked_at IS NULL", made.account_id)).toEqual({ n: 1 });

    // Now allow the batch to commit.
    failRevokeEvent = false;
    requests.length = 0;
    const res = await runRevoke(
      {
        accountId: made.account_id,
        actor: "ops",
        now: h.clock.now + 500,
        brainUrl: "https://brain.test",
        brainToken: "brain-admin-test",
      },
      client,
      h.mock.fetch,
    );
    expect(res).toEqual({
      action: "revoke",
      account_id: made.account_id,
      seat_id: made.seat_id,
      revoked: true,
      already_revoked: false,
      devices_revoked: 1,
      brain_notified: true,
    });

    // 1 lookup batch (2 SELECTs) + 1 atomic mutating batch (8 statements) + 1 post-Brain DELETE erasure_jobs.
    expect(requests).toHaveLength(3);
    expect(requests[0]!.body.batch).toHaveLength(2);
    expect(requests[1]!.body.batch).toHaveLength(8);
    expect(requests[2]!.body.sql).toContain("DELETE FROM erasure_jobs");
    for (const req of requests) {
      const items = req.body.batch ?? [{ params: req.body.params ?? [] }];
      for (const item of items) {
        for (const p of item.params ?? []) expect(typeof p).toBe("string");
      }
    }

    expect(brainCalls).toEqual([
      { path: "/v1/devices/revoke", body: { device_id: "bench-rev-1", tenant_id: made.account_id, seat_id: made.seat_id } },
      { path: "/v1/seats/erase", body: { tenant_id: made.account_id, seat_id: made.seat_id } },
    ]);

    const tsAfter = h.db.get<{ revoked_at: unknown }>("SELECT revoked_at FROM test_seats WHERE account_id = ?", made.account_id)!;
    expect(typeof tsAfter.revoked_at).toBe("number");
    expect(tsAfter.revoked_at).toBe(h.clock.now + 500);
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

    // Idempotent second revoke: reports already_revoked: true, devices_revoked: 0, and inserts no duplicate job/event.
    const revokedEventsBefore = h.db.get<{ n: number }>(
      "SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ? AND kind = 'revoked'",
      made.account_id,
    )!.n;
    const again = await runRevoke(
      {
        accountId: made.account_id,
        actor: "ops",
        now: h.clock.now + 1000,
        brainUrl: "https://brain.test",
        brainToken: "brain-admin-test",
      },
      client,
      h.mock.fetch,
    );
    expect(again).toMatchObject({ revoked: true, already_revoked: true, devices_revoked: 0, brain_notified: true });
    expect(h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", made.account_id)).toEqual({ n: 0 });
    expect(
      h.db.get("SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ? AND kind = 'revoked'", made.account_id),
    ).toEqual({ n: revokedEventsBefore });
  });

  it("revoke leaves zero rows in erasure_jobs and test_seat_events if the seat is deleted between lookup and write batches", async () => {
    const h = await createHarness();
    const { client: baseClient } = createSqliteD1HttpClient(h.db);
    const hex = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const made = await runMake({ label: "bench-delete-race", plan: "paid", codeSha256Hex: hex, actor: "ci", now: h.clock.now }, baseClient);

    let brainCalled = false;
    h.mock.on("https://brain.test/", () => {
      brainCalled = true;
      return json({ erased: true, logged: true });
    });

    // Simulate the seat being deleted immediately after the lookup batch returns.
    let batchCount = 0;
    const racingClient = {
      query: baseClient.query.bind(baseClient),
      async batch(statements: Parameters<typeof baseClient.batch>[0]) {
        batchCount++;
        const res = await baseClient.batch(statements);
        if (batchCount === 1) {
          h.db.raw.prepare("DELETE FROM users WHERE id = ?").run(made.seat_id);
        }
        return res;
      },
    };

    const eventsBefore = h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ?", made.account_id)!.n;
    await expect(
      runRevoke(
        {
          accountId: made.account_id,
          actor: "ops",
          now: h.clock.now + 500,
          brainUrl: "https://brain.test",
          brainToken: "brain-admin-test",
        },
        racingClient,
        h.mock.fetch,
      ),
    ).rejects.toThrow(/not found/i);

    expect(brainCalled).toBe(false);
    expect(h.db.get("SELECT COUNT(*) AS n FROM erasure_jobs WHERE tenant_id = ?", made.account_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ? AND kind = 'revoked'", made.account_id)).toEqual({ n: 0 });
    expect(h.db.get("SELECT COUNT(*) AS n FROM test_seat_events WHERE account_id = ?", made.account_id)).toEqual({ n: eventsBefore });
  });

  it("revoke keeps erasure_jobs pending when tamma-brain is unreachable, omits logged:true, or secrets are missing", async () => {
    const h = await createHarness();
    const { client } = createSqliteD1HttpClient(h.db);
    h.mock.on("https://brain.test/v1/seats/erase", () => json({ erased: true })); // missing logged: true

    // 1. tamma-brain omits logged: true -> brain_notified: false, erasure job stays queued.
    const hex1 = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const s1 = await runMake({ label: "bench-brain-unlogged", plan: "paid", codeSha256Hex: hex1, actor: "ci", now: h.clock.now }, client);
    const r1 = await runRevoke(
      {
        accountId: s1.account_id,
        actor: "ops",
        now: h.clock.now + 100,
        brainUrl: "https://brain.test",
        brainToken: "brain-admin-test",
      },
      client,
      h.mock.fetch,
    );
    expect(r1).toMatchObject({ revoked: true, brain_notified: false, brain_reason: "not_logged" });
    expect(h.db.get("SELECT attempts, last_error FROM erasure_jobs WHERE tenant_id = ?", s1.account_id)).toEqual({
      attempts: 1,
      last_error: "not_logged",
    });

    // 2. Both TAMMA_BRAIN_URL and TAMMA_BRAIN_ADMIN_TOKEN unset -> MUST NOT discard erasure_jobs!
    const hex2 = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const s2 = await runMake({ label: "bench-no-brain", plan: "free", codeSha256Hex: hex2, actor: "ci", now: h.clock.now }, client);
    const r2 = await runRevoke({ accountId: s2.account_id, actor: "ops", now: h.clock.now + 10 }, client, h.mock.fetch);
    expect(r2).toMatchObject({ revoked: true, brain_notified: false, brain_reason: "unconfigured" });
    expect(h.db.get("SELECT attempts, last_error FROM erasure_jobs WHERE tenant_id = ?", s2.account_id)).toEqual({
      attempts: 1,
      last_error: "unconfigured",
    });

    // 3. Only one of TAMMA_BRAIN_URL / TAMMA_BRAIN_ADMIN_TOKEN set -> erasure_jobs stays pending.
    const hex3 = createHash("sha256").update(`tse_${randomToken(32)}`, "utf8").digest("hex");
    const s3 = await runMake({ label: "bench-half-brain", plan: "free", codeSha256Hex: hex3, actor: "ci", now: h.clock.now }, client);
    const r3 = await runRevoke(
      { accountId: s3.account_id, actor: "ops", now: h.clock.now + 20, brainUrl: "https://brain.test" },
      client,
      h.mock.fetch,
    );
    expect(r3).toMatchObject({ revoked: true, brain_notified: false, brain_reason: "misconfigured" });
    expect(h.db.get("SELECT attempts, last_error FROM erasure_jobs WHERE tenant_id = ?", s3.account_id)).toEqual({
      attempts: 1,
      last_error: "misconfigured",
    });

    // Unknown account fails closed.
    await expect(runRevoke({ accountId: "acct_missing", actor: "ops" }, client, h.mock.fetch)).rejects.toThrow(/not found/i);
  });
});
