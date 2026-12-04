#!/usr/bin/env node
/**
 * Fail-closed D1 operations for GitHub Actions test-seat workflows:
 *   - make:     create a test seat + store SHA-256(enrollment_code) in one atomic D1 file execution
 *   - set-plan: update a live test seat's plan ('free' | 'paid')
 *   - revoke:   revoke a test seat, its devices/codes/sessions, queue erasure, and notify tamma-brain
 *
 * Security invariants:
 *   - Never accepts or logs plaintext `tse_` enrollment codes (only lowercase 64-char hex SHA-256).
 *   - Converts lowercase hex SHA-256 -> unpadded 43-char base64url to match `sha256B64url(code)`.
 *   - Validates every input strictly and formats every SQL literal through `sqlString`/`sqlInt`.
 *   - Invokes wrangler via `execFileSync` (no shell) using a resolved D1 UUID in a temp config.
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync, chmodSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const ENROLLMENT_CODE_TTL_MS = 15 * 60 * 1000;
export const TEST_SEAT_EMAIL_DOMAIN = "test-seat.invalid";
export const MAX_ID_CHARS = 128;
export const MAX_LABEL_CHARS = 64;
export const DEFAULT_DB_NAME = "tamma-desktop-web";

const HEX_SHA256_RE = /^[0-9a-f]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isForbiddenLabelCodePoint(c) {
  return (
    c < 0x20 ||
    c === 0x7f ||
    (c >= 0x80 && c < 0xa0) ||
    (c >= 0x200b && c <= 0x200f) ||
    c === 0x2028 ||
    c === 0x2029 ||
    (c >= 0x202a && c <= 0x202e) ||
    (c >= 0x2066 && c <= 0x2069)
  );
}

/** Mirror of `src/lib/validate.ts:isValidId`. */
export function isValidId(s) {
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

export function validateAccountId(raw) {
  if (!isValidId(raw)) {
    throw new Error("account_id must be 1..128 ASCII characters from [A-Za-z0-9_.:-]");
  }
  return raw;
}

/** Strict validation: trimmed, 1..64 code points, zero control/bidi characters. */
export function validateLabel(raw) {
  if (typeof raw !== "string") {
    throw new Error("label must be a non-empty string");
  }
  for (const ch of raw) {
    if (isForbiddenLabelCodePoint(ch.codePointAt(0))) {
      throw new Error("label must not contain control or invisible formatting characters");
    }
  }
  const trimmed = raw.trim();
  const len = [...trimmed].length;
  if (len === 0 || len > MAX_LABEL_CHARS) {
    throw new Error(`label must be between 1 and ${MAX_LABEL_CHARS} characters after trimming`);
  }
  return trimmed;
}

export function validatePlan(raw) {
  if (raw !== "free" && raw !== "paid") {
    throw new Error('plan must be "free" or "paid"');
  }
  return raw;
}

export function validateCodeSha256(raw) {
  if (typeof raw !== "string" || !HEX_SHA256_RE.test(raw)) {
    throw new Error("code_sha256 must be exactly 64 lowercase hexadecimal characters");
  }
  return raw;
}

/**
 * Convert a validated 64-char lowercase hex SHA-256 digest to unpadded base64url (43 chars),
 * matching `sha256B64url(code)` stored in `test_seat_enrollment_codes.code_hash`.
 */
export function codeSha256HexToB64url(hex) {
  const validHex = validateCodeSha256(hex);
  const b64url = Buffer.from(validHex, "hex").toString("base64url");
  if (b64url.length !== 43) {
    throw new Error("unexpected base64url digest length");
  }
  return b64url;
}

export function planEntitlement(plan) {
  const valid = validatePlan(plan);
  return valid === "paid" ? { seatTier: "pro", tammaAiEnabled: 1 } : { seatTier: "free", tammaAiEnabled: 0 };
}

export function formatWorkflowActor(raw) {
  const input = typeof raw === "string" ? raw : "";
  let safe = "";
  for (let i = 0; i < input.length && safe.length < 64; i++) {
    const c = input.charCodeAt(i);
    const ok =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 || // -
      c === 95 || // _
      c === 46; // .
    if (ok) safe += input[i];
  }
  return `workflow:${safe || "unknown"}`;
}

export function randomId(prefix) {
  if (!isValidId(prefix)) throw new Error("invalid id prefix");
  return `${prefix}_${randomBytes(16).toString("hex")}`;
}

export function sqlString(value) {
  if (typeof value !== "string" || value.includes("\0")) {
    throw new Error("SQL string literal must be a string without NUL bytes");
  }
  return `'${value.replaceAll("'", "''")}'`;
}

export function sqlInt(value) {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Error("SQL integer literal must be a safe integer");
  }
  return String(value);
}

/**
 * Build atomic SQL statements matching `createTestSeat` + `issueEnrollmentCode`
 * in `src/lib/test-seats.ts`. D1 wraps `--file` execution in a transaction.
 */
export function buildMakeTestSeatSql({ label, plan, codeSha256Hex, actor, now = Date.now(), ids = {} }) {
  const validLabel = validateLabel(label);
  const validPlan = validatePlan(plan);
  const codeHash = codeSha256HexToB64url(codeSha256Hex);
  const createdBy = formatWorkflowActor(actor);
  sqlInt(now);

  const seatId = validateAccountId(ids.seatId ?? randomId("usr"));
  const accountId = validateAccountId(ids.accountId ?? randomId("acct"));
  const createdEventId = validateAccountId(ids.createdEventId ?? randomId("tse"));
  const codeEventId = validateAccountId(ids.codeEventId ?? randomId("tse"));
  const ent = planEntitlement(validPlan);
  const email = `${seatId}@${TEST_SEAT_EMAIL_DOMAIN}`;
  const expiresAtMs = now + ENROLLMENT_CODE_TTL_MS;

  const sql = [
    `INSERT INTO users (id, email, email_verified_at, display_name, avatar_url, created_at, updated_at) VALUES (${sqlString(seatId)}, ${sqlString(email)}, NULL, ${sqlString(validLabel)}, NULL, ${sqlInt(now)}, ${sqlInt(now)});`,
    `INSERT INTO accounts (id, owner_user_id, seat_tier, tamma_ai_enabled, created_at, updated_at) VALUES (${sqlString(accountId)}, ${sqlString(seatId)}, ${sqlString(ent.seatTier)}, ${sqlInt(ent.tammaAiEnabled)}, ${sqlInt(now)}, ${sqlInt(now)});`,
    `INSERT INTO test_seats (account_id, user_id, label, plan, created_by, revoked_at, created_at) VALUES (${sqlString(accountId)}, ${sqlString(seatId)}, ${sqlString(validLabel)}, ${sqlString(validPlan)}, ${sqlString(createdBy)}, NULL, ${sqlInt(now)});`,
    `INSERT INTO test_seat_enrollment_codes (code_hash, account_id, created_by, expires_at, used_at, created_at) VALUES (${sqlString(codeHash)}, ${sqlString(accountId)}, ${sqlString(createdBy)}, ${sqlInt(expiresAtMs)}, NULL, ${sqlInt(now)});`,
    `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (${sqlString(createdEventId)}, ${sqlString(accountId)}, 'created', ${sqlString(createdBy)}, NULL, ${sqlString(validPlan)}, ${sqlInt(now)});`,
    `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (${sqlString(codeEventId)}, ${sqlString(accountId)}, 'code_issued', ${sqlString(createdBy)}, NULL, NULL, ${sqlInt(now)});`,
  ].join("\n");

  return {
    accountId,
    seatId,
    label: validLabel,
    plan: validPlan,
    seatTier: ent.seatTier,
    tammaAiEnabled: ent.tammaAiEnabled === 1,
    codeHash,
    createdBy,
    expiresAtMs,
    sql,
  };
}

export function buildSelectSeatSql(accountId) {
  const validAccountId = validateAccountId(accountId);
  return `SELECT account_id, user_id, label, plan, revoked_at FROM test_seats WHERE account_id = ${sqlString(validAccountId)};`;
}

export function buildSelectDevicesSql(accountId) {
  const validAccountId = validateAccountId(accountId);
  return `SELECT device_id, revoked_at FROM desktop_devices WHERE account_id = ${sqlString(validAccountId)};`;
}

/** Build atomic SQL matching `setTestSeatPlan` in `src/lib/test-seats.ts`. */
export function buildSetPlanSql({ accountId, plan, actor, now = Date.now(), eventId }) {
  const validAccountId = validateAccountId(accountId);
  const validPlan = validatePlan(plan);
  const actorId = formatWorkflowActor(actor);
  const evtId = validateAccountId(eventId ?? randomId("tse"));
  sqlInt(now);
  const ent = planEntitlement(validPlan);

  const sql = [
    `UPDATE test_seats SET plan = ${sqlString(validPlan)} WHERE account_id = ${sqlString(validAccountId)} AND revoked_at IS NULL;`,
    `UPDATE accounts SET seat_tier = ${sqlString(ent.seatTier)}, tamma_ai_enabled = ${sqlInt(ent.tammaAiEnabled)}, updated_at = ${sqlInt(now)} WHERE id = ${sqlString(validAccountId)} AND EXISTS (SELECT 1 FROM test_seats WHERE account_id = ${sqlString(validAccountId)} AND revoked_at IS NULL);`,
    `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) SELECT ${sqlString(evtId)}, ${sqlString(validAccountId)}, 'plan_set', ${sqlString(actorId)}, NULL, ${sqlString(validPlan)}, ${sqlInt(now)} WHERE EXISTS (SELECT 1 FROM test_seats WHERE account_id = ${sqlString(validAccountId)} AND revoked_at IS NULL);`,
  ].join("\n");

  return {
    accountId: validAccountId,
    plan: validPlan,
    seatTier: ent.seatTier,
    tammaAiEnabled: ent.tammaAiEnabled === 1,
    actorId,
    sql,
  };
}

/** Build atomic SQL matching `revokeTestSeat` in `src/lib/test-seats.ts`. */
export function buildRevokeSql({ accountId, seatId, deviceIds, actor, now = Date.now(), jobId, eventId }) {
  const validAccountId = validateAccountId(accountId);
  const validSeatId = validateAccountId(seatId);
  if (!Array.isArray(deviceIds)) throw new Error("deviceIds must be an array");
  const validDeviceIds = deviceIds.map((id) => validateAccountId(id));
  const actorId = formatWorkflowActor(actor);
  const erasureJobId = validateAccountId(jobId ?? randomId("erase"));
  const evtId = validateAccountId(eventId ?? randomId("tse"));
  sqlInt(now);

  const sql = [
    `UPDATE test_seats SET revoked_at = COALESCE(revoked_at, ${sqlInt(now)}), revoked_by = COALESCE(revoked_by, ${sqlString(actorId)}) WHERE account_id = ${sqlString(validAccountId)};`,
    `UPDATE desktop_devices SET revoked_at = COALESCE(revoked_at, ${sqlInt(now)}), refresh_token_hash = NULL WHERE account_id = ${sqlString(validAccountId)};`,
    `DELETE FROM test_seat_enrollment_codes WHERE account_id = ${sqlString(validAccountId)};`,
    `DELETE FROM sessions WHERE user_id = ${sqlString(validSeatId)} OR account_id = ${sqlString(validAccountId)};`,
    `DELETE FROM device_auth_requests WHERE approved_account_id = ${sqlString(validAccountId)};`,
    `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, created_at, updated_at) VALUES (${sqlString(erasureJobId)}, ${sqlString(validAccountId)}, ${sqlString(validSeatId)}, ${sqlString(JSON.stringify(validDeviceIds))}, NULL, ${sqlInt(now)}, ${sqlInt(now)});`,
    `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (${sqlString(evtId)}, ${sqlString(validAccountId)}, 'revoked', ${sqlString(actorId)}, NULL, NULL, ${sqlInt(now)});`,
  ].join("\n");

  return {
    accountId: validAccountId,
    seatId: validSeatId,
    jobId: erasureJobId,
    actorId,
    sql,
  };
}

export function buildCompleteErasureJobSql(jobId) {
  const validJobId = validateAccountId(jobId);
  return `DELETE FROM erasure_jobs WHERE id = ${sqlString(validJobId)};`;
}

export function buildFailErasureJobSql({ jobId, failedDeviceIds, error = "brain", now = Date.now() }) {
  const validJobId = validateAccountId(jobId);
  if (!Array.isArray(failedDeviceIds)) throw new Error("failedDeviceIds must be an array");
  const validDeviceIds = failedDeviceIds.map((id) => validateAccountId(id));
  sqlInt(now);
  return `UPDATE erasure_jobs SET device_ids = ${sqlString(JSON.stringify(validDeviceIds))}, attempts = attempts + 1, last_error = ${sqlString(String(error))}, updated_at = ${sqlInt(now)} WHERE id = ${sqlString(validJobId)};`;
}

/**
 * Notify tamma-brain of device revocations and seat erasure, matching
 * `runErasureJob` + `notifyBrainRevoke` + `brainEraseSeat` in `src/lib/`.
 */
export async function notifyBrainForRevoke({
  brainUrl,
  brainToken,
  accountId,
  seatId,
  deviceIds,
  fetchImpl = fetch,
}) {
  const url = typeof brainUrl === "string" ? brainUrl.trim() : "";
  const token = typeof brainToken === "string" ? brainToken.trim() : "";
  if (!url && !token) {
    return { brainNotified: true, failedDeviceIds: [], reason: "unconfigured" };
  }
  if (!url || !token) {
    return { brainNotified: false, failedDeviceIds: [...deviceIds], reason: "misconfigured" };
  }

  let revokeEndpoint;
  let eraseEndpoint;
  try {
    const base = new URL(url);
    if (base.protocol !== "https:" && base.protocol !== "http:") {
      return { brainNotified: false, failedDeviceIds: [...deviceIds], reason: "misconfigured" };
    }
    revokeEndpoint = new URL("/v1/devices/revoke", base);
    eraseEndpoint = new URL("/v1/seats/erase", base);
  } catch {
    return { brainNotified: false, failedDeviceIds: [...deviceIds], reason: "misconfigured" };
  }

  const postJson = async (endpoint, payload) => {
    try {
      const res = await fetchImpl(endpoint.toString(), {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) return { ok: false, status: res.status };
      const text = await res.text();
      if (text.trim() === "") return { ok: true, data: undefined };
      try {
        return { ok: true, data: JSON.parse(text) };
      } catch {
        return { ok: false, reason: "bad_response" };
      }
    } catch {
      return { ok: false, reason: "unreachable" };
    }
  };

  const failedDeviceIds = [];
  for (const deviceId of deviceIds) {
    const res = await postJson(revokeEndpoint, {
      device_id: deviceId,
      tenant_id: accountId,
      seat_id: seatId,
    });
    if (!res.ok) failedDeviceIds.push(deviceId);
  }

  const eraseRes = await postJson(eraseEndpoint, {
    tenant_id: accountId,
    seat_id: seatId,
  });
  const logged = eraseRes.ok && eraseRes.data && eraseRes.data.logged === true;
  if (logged) {
    return { brainNotified: true, failedDeviceIds: [] };
  }
  return {
    brainNotified: false,
    failedDeviceIds,
    reason: eraseRes.ok ? "not_logged" : (eraseRes.reason ?? `http_${eraseRes.status}`),
  };
}

export async function runMake(opts, executor) {
  const built = buildMakeTestSeatSql(opts);
  await executor.execFile(built.sql);
  return {
    action: "make",
    account_id: built.accountId,
    seat_id: built.seatId,
    label: built.label,
    plan: built.plan,
    seat_tier: built.seatTier,
    tamma_ai_enabled: built.tammaAiEnabled,
    expires_at_ms: built.expiresAtMs,
    expires_at_iso: new Date(built.expiresAtMs).toISOString(),
  };
}

export async function runSetPlan(opts, executor) {
  const accountId = validateAccountId(opts.accountId);
  const plan = validatePlan(opts.plan);
  const rows = await executor.query(buildSelectSeatSql(accountId));
  const seat = rows[0];
  if (!seat) {
    throw new Error(`Test seat not found: ${accountId}`);
  }
  if (seat.revoked_at !== null && seat.revoked_at !== undefined) {
    throw new Error(`Test seat is already revoked: ${accountId}`);
  }
  const built = buildSetPlanSql({ ...opts, accountId, plan });
  await executor.execFile(built.sql);
  return {
    action: "set-plan",
    account_id: built.accountId,
    seat_id: seat.user_id,
    plan: built.plan,
    seat_tier: built.seatTier,
    tamma_ai_enabled: built.tammaAiEnabled,
  };
}

export async function runRevoke(opts, executor, fetchImpl = fetch) {
  const accountId = validateAccountId(opts.accountId);
  const now = opts.now ?? Date.now();
  const seatRows = await executor.query(buildSelectSeatSql(accountId));
  const seat = seatRows[0];
  if (!seat) {
    throw new Error(`Test seat not found: ${accountId}`);
  }
  const devices = await executor.query(buildSelectDevicesSql(accountId));
  const deviceIds = devices.map((d) => d.device_id);
  const devicesRevoked = devices.filter((d) => d.revoked_at === null || d.revoked_at === undefined).length;

  const built = buildRevokeSql({
    accountId,
    seatId: seat.user_id,
    deviceIds,
    actor: opts.actor,
    now,
    jobId: opts.jobId,
    eventId: opts.eventId,
  });
  await executor.execFile(built.sql);

  const brain = await notifyBrainForRevoke({
    brainUrl: opts.brainUrl,
    brainToken: opts.brainToken,
    accountId,
    seatId: seat.user_id,
    deviceIds,
    fetchImpl,
  });

  if (brain.brainNotified) {
    await executor.execFile(buildCompleteErasureJobSql(built.jobId));
  } else {
    await executor.execFile(
      buildFailErasureJobSql({
        jobId: built.jobId,
        failedDeviceIds: brain.failedDeviceIds,
        error: "brain",
        now,
      }),
    );
  }

  return {
    action: "revoke",
    account_id: accountId,
    seat_id: seat.user_id,
    revoked: true,
    devices_revoked: devicesRevoked,
    brain_notified: brain.brainNotified,
    ...(brain.reason ? { brain_reason: brain.reason } : {}),
  };
}

function parseWranglerJson(raw, context) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`wrangler ${context} returned non-JSON output`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`wrangler ${context} returned unexpected JSON shape`);
  }
  for (const entry of parsed) {
    if (!entry || entry.success !== true) {
      throw new Error(`wrangler ${context} reported statement failure`);
    }
  }
  return parsed;
}

export function createWranglerD1Executor({ dbName = DEFAULT_DB_NAME } = {}) {
  const listRaw = execFileSync("pnpm", ["exec", "wrangler", "d1", "list", "--json"], {
    encoding: "utf8",
  });
  let dbs;
  try {
    dbs = JSON.parse(listRaw);
  } catch {
    throw new Error("wrangler d1 list returned non-JSON output");
  }
  const db = Array.isArray(dbs) ? dbs.find((d) => d && d.name === dbName) : null;
  if (!db || typeof db.uuid !== "string" || !UUID_RE.test(db.uuid)) {
    throw new Error(`D1 database "${dbName}" not found (fail-closed; refusing to auto-create)`);
  }

  const workDir = mkdtempSync(join(tmpdir(), "tamma-test-seat-ops-"));
  chmodSync(workDir, 0o700);
  const configPath = join(workDir, "wrangler.json");
  writeFileSync(
    configPath,
    JSON.stringify({
      name: dbName,
      compatibility_date: "2025-11-01",
      d1_databases: [
        {
          binding: "DB",
          database_name: dbName,
          database_id: db.uuid,
        },
      ],
    }),
    { mode: 0o600 },
  );

  let fileCounter = 0;

  return {
    databaseUuid: db.uuid,
    async query(sql) {
      const out = execFileSync(
        "pnpm",
        ["exec", "wrangler", "d1", "execute", "DB", "--remote", "--config", configPath, "--command", sql, "--json"],
        { encoding: "utf8" },
      );
      const parsed = parseWranglerJson(out, "d1 execute --command");
      return parsed[0]?.results ?? [];
    },
    async execFile(sql) {
      const sqlPath = join(workDir, `op-${++fileCounter}.sql`);
      writeFileSync(sqlPath, `${sql}\n`, { mode: 0o600 });
      try {
        const out = execFileSync(
          "pnpm",
          ["exec", "wrangler", "d1", "execute", "DB", "--remote", "--config", configPath, "--file", sqlPath, "--yes", "--json"],
          { encoding: "utf8" },
        );
        parseWranglerJson(out, "d1 execute --file");
      } finally {
        try {
          unlinkSync(sqlPath);
        } catch {
          // best effort
        }
      }
    },
    cleanup() {
      rmSync(workDir, { recursive: true, force: true });
    },
  };
}

function writeStepSummary(result) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  const escapeCell = (v) => String(v).replaceAll("`", "'").replaceAll("|", "\\|");
  const rows = Object.entries(result).map(([k, v]) => `| \`${escapeCell(k)}\` | \`${escapeCell(v)}\` |`);
  const md = [
    `### Test seat operation: \`${result.action}\``,
    "",
    "| Field | Value |",
    "| --- | --- |",
    ...rows,
    "",
  ].join("\n");
  appendFileSync(summaryPath, md, "utf8");
}

async function main() {
  const action = (process.argv[2] ?? process.env.TEST_SEAT_ACTION ?? "").trim();
  if (action !== "make" && action !== "set-plan" && action !== "revoke") {
    throw new Error('action must be one of: "make", "set-plan", "revoke"');
  }

  // Validate inputs BEFORE touching Cloudflare or D1 (fail closed fast).
  const actor = process.env.TEST_SEAT_ACTOR ?? process.env.GITHUB_ACTOR ?? "unknown";
  if (action === "make") {
    validateLabel(process.env.TEST_SEAT_LABEL);
    validatePlan(process.env.TEST_SEAT_PLAN);
    validateCodeSha256(process.env.TEST_SEAT_CODE_SHA256);
  } else if (action === "set-plan") {
    validateAccountId(process.env.TEST_SEAT_ACCOUNT_ID);
    validatePlan(process.env.TEST_SEAT_PLAN);
  } else if (action === "revoke") {
    validateAccountId(process.env.TEST_SEAT_ACCOUNT_ID);
  }

  const executor = createWranglerD1Executor({
    dbName: process.env.TEST_SEAT_DB_NAME || DEFAULT_DB_NAME,
  });

  try {
    let result;
    if (action === "make") {
      result = await runMake(
        {
          label: process.env.TEST_SEAT_LABEL,
          plan: process.env.TEST_SEAT_PLAN,
          codeSha256Hex: process.env.TEST_SEAT_CODE_SHA256,
          actor,
        },
        executor,
      );
    } else if (action === "set-plan") {
      result = await runSetPlan(
        {
          accountId: process.env.TEST_SEAT_ACCOUNT_ID,
          plan: process.env.TEST_SEAT_PLAN,
          actor,
        },
        executor,
      );
    } else {
      result = await runRevoke(
        {
          accountId: process.env.TEST_SEAT_ACCOUNT_ID,
          actor,
          brainUrl: process.env.TAMMA_BRAIN_URL,
          brainToken: process.env.TAMMA_BRAIN_ADMIN_TOKEN,
        },
        executor,
      );
      if (!result.brain_notified) {
        console.log(
          `::warning::D1 revocation succeeded for ${result.account_id}, but tamma-brain erasure is pending (${result.brain_reason ?? "retry"}); the hourly cron will retry.`,
        );
      }
    }

    writeStepSummary(result);
    console.log(JSON.stringify(result, null, 2));
  } finally {
    executor.cleanup();
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`::error::${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
