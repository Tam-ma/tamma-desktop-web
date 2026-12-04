#!/usr/bin/env node
/**
 * Fail-closed Cloudflare D1 HTTP API operations for GitHub Actions test-seat workflows:
 *   - make:     create a test seat + store SHA-256(enrollment_code) via parameterized D1 /query calls
 *   - set-plan: update a live test seat's plan ('free' | 'paid'), verifying meta.changes > 0
 *   - revoke:   revoke a test seat, its devices/codes/sessions, queue erasure_jobs, and notify tamma-brain
 *
 * Security invariants:
 *   - Never accepts or logs plaintext `tse_` enrollment codes (only lowercase 64-char hex SHA-256).
 *   - Converts lowercase hex SHA-256 -> unpadded 43-char base64url to match `sha256B64url(code)`.
 *   - Uses Cloudflare D1 REST `/query` with bound `params` (no SQL string interpolation, no DB-blocking /import).
 *   - Never discards pending `erasure_jobs` unless `tamma-brain` confirms `logged: true`.
 *   - Never logs raw `process.env` values or secrets.
 */
import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const ENROLLMENT_CODE_TTL_MS = 15 * 60 * 1000;
export const TEST_SEAT_EMAIL_DOMAIN = "test-seat.invalid";
export const MAX_ID_CHARS = 128;
export const MAX_LABEL_CHARS = 64;
export const DEFAULT_DB_NAME = "tamma-desktop-web";
export const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";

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

/** Return canonical literal "free" | "paid" so no caller env taint propagates. */
export function validatePlan(raw) {
  if (raw === "free") return "free";
  if (raw === "paid") return "paid";
  throw new Error('plan must be "free" or "paid"');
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

function assertTimestamp(now) {
  if (typeof now !== "number" || !Number.isSafeInteger(now) || now < 0) {
    throw new Error("timestamp must be a non-negative safe integer");
  }
  return now;
}

/**
 * Resolve a Cloudflare D1 database UUID by exact name via the Cloudflare REST API.
 * Fails closed if the database does not exist (never auto-creates).
 */
export async function resolveD1DatabaseUuid({
  cfAccountId,
  cfApiToken,
  dbName = DEFAULT_DB_NAME,
  apiBase = CLOUDFLARE_API_BASE,
  fetchImpl = fetch,
}) {
  if (!isValidId(cfAccountId)) throw new Error("CLOUDFLARE_ACCOUNT_ID is missing or invalid");
  if (typeof cfApiToken !== "string" || cfApiToken.trim().length === 0) {
    throw new Error("CLOUDFLARE_API_TOKEN is missing");
  }
  if (!isValidId(dbName)) throw new Error("D1 database name is invalid");

  const url = `${apiBase.replace(/\/+$/, "")}/accounts/${encodeURIComponent(cfAccountId)}/d1/database?name=${encodeURIComponent(dbName)}`;
  let res;
  try {
    res = await fetchImpl(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${cfApiToken.trim()}`,
        Accept: "application/json",
      },
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new Error("Cloudflare D1 list request failed (network or timeout)");
  }
  if (!res.ok) {
    throw new Error(`Cloudflare D1 list request failed with HTTP ${res.status}`);
  }
  let body;
  try {
    body = await res.json();
  } catch {
    throw new Error("Cloudflare D1 list returned non-JSON response");
  }
  if (!body || body.success !== true || !Array.isArray(body.result)) {
    throw new Error("Cloudflare D1 list reported failure");
  }
  const db = body.result.find((d) => d && d.name === dbName);
  if (!db || typeof db.uuid !== "string" || !UUID_RE.test(db.uuid)) {
    throw new Error("Configured D1 database not found (fail-closed; refusing to auto-create)");
  }
  return db.uuid;
}

/**
 * Create a D1 client that executes parameterized SQL statements via
 * `POST /accounts/{account_id}/d1/database/{uuid}/query` (never the DB-blocking `/import` endpoint).
 */
export function createCloudflareD1Client({
  cfAccountId,
  cfApiToken,
  databaseUuid,
  apiBase = CLOUDFLARE_API_BASE,
  fetchImpl = fetch,
}) {
  if (!isValidId(cfAccountId)) throw new Error("CLOUDFLARE_ACCOUNT_ID is missing or invalid");
  if (typeof cfApiToken !== "string" || cfApiToken.trim().length === 0) {
    throw new Error("CLOUDFLARE_API_TOKEN is missing");
  }
  if (typeof databaseUuid !== "string" || !UUID_RE.test(databaseUuid)) {
    throw new Error("D1 database UUID is invalid");
  }

  const endpoint = `${apiBase.replace(/\/+$/, "")}/accounts/${encodeURIComponent(cfAccountId)}/d1/database/${encodeURIComponent(databaseUuid)}/query`;

  return {
    databaseUuid,
    async query(sql, params = []) {
      let res;
      try {
        res = await fetchImpl(endpoint, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${cfApiToken.trim()}`,
            Accept: "application/json",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ sql, params }),
          redirect: "manual",
          signal: AbortSignal.timeout(15_000),
        });
      } catch {
        throw new Error("Cloudflare D1 query request failed (network or timeout)");
      }
      if (!res.ok) {
        throw new Error(`Cloudflare D1 query failed with HTTP ${res.status}`);
      }
      let body;
      try {
        body = await res.json();
      } catch {
        throw new Error("Cloudflare D1 query returned non-JSON response");
      }
      if (!body || body.success !== true || !Array.isArray(body.result) || body.result.length === 0) {
        throw new Error("Cloudflare D1 query reported failure");
      }
      const first = body.result[0];
      if (!first || first.success !== true) {
        throw new Error("Cloudflare D1 statement failed");
      }
      return {
        results: Array.isArray(first.results) ? first.results : [],
        changes: Number(first.meta?.changes ?? 0),
      };
    },
  };
}

/**
 * Notify tamma-brain of device revocations and seat erasure, matching
 * `runErasureJob` + `notifyBrainRevoke` + `brainEraseSeat` in `src/lib/`.
 *
 * Fail-closed: if TAMMA_BRAIN_URL or TAMMA_BRAIN_ADMIN_TOKEN is missing/blank
 * or invalid, returns `brainNotified: false` so the `erasure_jobs` row stays
 * queued in D1 for the Worker's hourly cron to retry.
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
    return { brainNotified: false, failedDeviceIds: [...deviceIds], reason: "unconfigured" };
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
      if (!res.ok) return { ok: false, reason: "http_error" };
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
    reason: eraseRes.ok ? "not_logged" : (eraseRes.reason ?? "http_error"),
  };
}

/**
 * Create a test seat and insert its one-time enrollment code hash via parameterized D1 queries.
 * Cleans up the created user (ON DELETE CASCADE) if any subsequent insert fails.
 */
export async function runMake(opts, client) {
  const validLabel = validateLabel(opts.label);
  const validPlan = validatePlan(opts.plan);
  const codeHash = codeSha256HexToB64url(opts.codeSha256Hex);
  const createdBy = formatWorkflowActor(opts.actor);
  const now = assertTimestamp(opts.now ?? Date.now());

  const seatId = validateAccountId(opts.ids?.seatId ?? randomId("usr"));
  const accountId = validateAccountId(opts.ids?.accountId ?? randomId("acct"));
  const createdEventId = validateAccountId(opts.ids?.createdEventId ?? randomId("tse"));
  const codeEventId = validateAccountId(opts.ids?.codeEventId ?? randomId("tse"));
  const ent = planEntitlement(validPlan);
  const email = `${seatId}@${TEST_SEAT_EMAIL_DOMAIN}`;
  const expiresAtMs = now + ENROLLMENT_CODE_TTL_MS;

  // Fail closed before creating any user/account if the enrollment code hash already exists.
  const existingCode = await client.query(
    "SELECT 1 AS present FROM test_seat_enrollment_codes WHERE code_hash = ? LIMIT 1",
    [codeHash],
  );
  if (existingCode.results.length > 0) {
    throw new Error("Enrollment code hash already exists");
  }

  let userInserted = false;
  try {
    await client.query(
      "INSERT INTO users (id, email, email_verified_at, display_name, avatar_url, created_at, updated_at) VALUES (?, ?, NULL, ?, NULL, ?, ?)",
      [seatId, email, validLabel, now, now],
    );
    userInserted = true;

    await client.query(
      "INSERT INTO accounts (id, owner_user_id, seat_tier, tamma_ai_enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
      [accountId, seatId, ent.seatTier, ent.tammaAiEnabled, now, now],
    );
    await client.query(
      "INSERT INTO test_seats (account_id, user_id, label, plan, created_by, revoked_at, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?)",
      [accountId, seatId, validLabel, validPlan, createdBy, now],
    );
    await client.query(
      "INSERT INTO test_seat_enrollment_codes (code_hash, account_id, created_by, expires_at, used_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
      [codeHash, accountId, createdBy, expiresAtMs, now],
    );
  } catch (err) {
    if (userInserted) {
      try {
        await client.query("DELETE FROM users WHERE id = ?", [seatId]);
      } catch {
        // best-effort cleanup
      }
    }
    throw err;
  }

  await client.query(
    "INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (?, ?, 'created', ?, NULL, ?, ?)",
    [createdEventId, accountId, createdBy, validPlan, now],
  );
  await client.query(
    "INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (?, ?, 'code_issued', ?, NULL, NULL, ?)",
    [codeEventId, accountId, createdBy, now],
  );

  return {
    action: "make",
    account_id: accountId,
    seat_id: seatId,
    plan: validPlan,
    seat_tier: ent.seatTier,
    tamma_ai_enabled: ent.tammaAiEnabled === 1,
    expires_at_ms: expiresAtMs,
    expires_at_iso: new Date(expiresAtMs).toISOString(),
  };
}

/**
 * Update a live test seat's plan. Checks `meta.changes` on the guarded UPDATE
 * so a missing or concurrently revoked seat fails closed.
 */
export async function runSetPlan(opts, client) {
  const validAccountId = validateAccountId(opts.accountId);
  const validPlan = validatePlan(opts.plan);
  const actorId = formatWorkflowActor(opts.actor);
  const now = assertTimestamp(opts.now ?? Date.now());
  const eventId = validateAccountId(opts.eventId ?? randomId("tse"));
  const ent = planEntitlement(validPlan);

  const seatUpdate = await client.query(
    "UPDATE test_seats SET plan = ? WHERE account_id = ? AND revoked_at IS NULL",
    [validPlan, validAccountId],
  );
  if (seatUpdate.changes === 0) {
    throw new Error("Test seat not found or already revoked");
  }

  const acctUpdate = await client.query(
    `UPDATE accounts SET seat_tier = ?, tamma_ai_enabled = ?, updated_at = ?
      WHERE id = ? AND EXISTS (SELECT 1 FROM test_seats WHERE account_id = ? AND revoked_at IS NULL)`,
    [ent.seatTier, ent.tammaAiEnabled, now, validAccountId, validAccountId],
  );
  if (acctUpdate.changes === 0) {
    throw new Error("Test seat not found or already revoked");
  }

  const seatLookup = await client.query(
    "SELECT account_id, user_id FROM test_seats WHERE account_id = ? LIMIT 1",
    [validAccountId],
  );
  const seat = seatLookup.results[0];
  if (!seat || typeof seat.account_id !== "string" || typeof seat.user_id !== "string") {
    throw new Error("Test seat not found or already revoked");
  }

  await client.query(
    "INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (?, ?, 'plan_set', ?, NULL, ?, ?)",
    [eventId, seat.account_id, actorId, validPlan, now],
  );

  return {
    action: "set-plan",
    account_id: seat.account_id,
    seat_id: seat.user_id,
    plan: validPlan,
    seat_tier: ent.seatTier,
    tamma_ai_enabled: ent.tammaAiEnabled === 1,
  };
}

/**
 * Revoke a test seat, its devices, enrollment codes, sessions and device-auth
 * requests, queue `erasure_jobs`, and notify `tamma-brain`. Keeps `erasure_jobs`
 * pending unless `tamma-brain` confirms `logged: true`.
 */
export async function runRevoke(opts, client, fetchImpl = fetch) {
  const validAccountId = validateAccountId(opts.accountId);
  const actorId = formatWorkflowActor(opts.actor);
  const now = assertTimestamp(opts.now ?? Date.now());
  const jobId = validateAccountId(opts.jobId ?? randomId("erase"));
  const eventId = validateAccountId(opts.eventId ?? randomId("tse"));

  const seatLookup = await client.query(
    "SELECT account_id, user_id, revoked_at FROM test_seats WHERE account_id = ? LIMIT 1",
    [validAccountId],
  );
  const seat = seatLookup.results[0];
  if (!seat || typeof seat.account_id !== "string" || typeof seat.user_id !== "string") {
    throw new Error("Test seat not found");
  }
  const dbAccountId = seat.account_id;
  const dbSeatId = seat.user_id;
  const alreadyRevoked = seat.revoked_at !== null && seat.revoked_at !== undefined;

  const deviceLookup = await client.query(
    "SELECT device_id, revoked_at FROM desktop_devices WHERE account_id = ?",
    [dbAccountId],
  );
  const devices = deviceLookup.results;
  const deviceIds = devices
    .map((d) => d.device_id)
    .filter((id) => typeof id === "string" && isValidId(id));

  const seatRevoke = await client.query(
    "UPDATE test_seats SET revoked_at = COALESCE(revoked_at, ?), revoked_by = COALESCE(revoked_by, ?) WHERE account_id = ?",
    [now, actorId, dbAccountId],
  );
  if (seatRevoke.changes === 0) {
    throw new Error("Test seat not found");
  }

  const devRevoke = await client.query(
    "UPDATE desktop_devices SET revoked_at = COALESCE(revoked_at, ?), refresh_token_hash = NULL WHERE account_id = ? AND (revoked_at IS NULL OR refresh_token_hash IS NOT NULL)",
    [now, dbAccountId],
  );
  const devicesRevoked = devRevoke.changes;

  await client.query("DELETE FROM test_seat_enrollment_codes WHERE account_id = ?", [dbAccountId]);
  await client.query("DELETE FROM sessions WHERE user_id = ? OR account_id = ?", [dbSeatId, dbAccountId]);
  await client.query("DELETE FROM device_auth_requests WHERE approved_account_id = ?", [dbAccountId]);
  await client.query(
    "INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, ?, ?)",
    [jobId, dbAccountId, dbSeatId, JSON.stringify(deviceIds), now, now],
  );
  await client.query(
    "INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (?, ?, 'revoked', ?, NULL, NULL, ?)",
    [eventId, dbAccountId, actorId, now],
  );

  const brain = await notifyBrainForRevoke({
    brainUrl: opts.brainUrl,
    brainToken: opts.brainToken,
    accountId: dbAccountId,
    seatId: dbSeatId,
    deviceIds,
    fetchImpl,
  });

  if (brain.brainNotified) {
    await client.query("DELETE FROM erasure_jobs WHERE id = ?", [jobId]);
  } else {
    await client.query(
      "UPDATE erasure_jobs SET device_ids = ?, attempts = attempts + 1, last_error = ?, updated_at = ? WHERE id = ?",
      [JSON.stringify(brain.failedDeviceIds), brain.reason ?? "brain", now, jobId],
    );
  }

  return {
    action: "revoke",
    account_id: dbAccountId,
    seat_id: dbSeatId,
    revoked: true,
    already_revoked: alreadyRevoked,
    devices_revoked: devicesRevoked,
    brain_notified: brain.brainNotified,
    ...(brain.reason ? { brain_reason: brain.reason } : {}),
  };
}

function writeStepSummary(summaryPath, result) {
  if (!summaryPath) return;
  const rows = Object.entries(result).map(([k, v]) => `| \`${k}\` | \`${String(v)}\` |`);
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

function parseAction(raw) {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (trimmed === "make") return "make";
  if (trimmed === "set-plan") return "set-plan";
  if (trimmed === "revoke") return "revoke";
  throw new Error('action must be one of: "make", "set-plan", "revoke"');
}

async function main() {
  const action = parseAction(process.argv[2] ?? process.env.TEST_SEAT_ACTION);

  // Validate inputs BEFORE touching Cloudflare or D1 (fail closed fast).
  const actor = process.env.TEST_SEAT_ACTOR ?? process.env.GITHUB_ACTOR ?? "unknown";
  if (action === "make") {
    validateLabel(process.env.TEST_SEAT_LABEL);
    validatePlan(process.env.TEST_SEAT_PLAN);
    validateCodeSha256(process.env.TEST_SEAT_CODE_SHA256);
  } else if (action === "set-plan") {
    validateAccountId(process.env.TEST_SEAT_ACCOUNT_ID);
    validatePlan(process.env.TEST_SEAT_PLAN);
  } else {
    validateAccountId(process.env.TEST_SEAT_ACCOUNT_ID);
  }

  const cfAccountId = (process.env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
  const cfApiToken = (process.env.CLOUDFLARE_API_TOKEN ?? "").trim();
  const dbName = (process.env.TEST_SEAT_DB_NAME ?? "").trim() || DEFAULT_DB_NAME;

  const databaseUuid = await resolveD1DatabaseUuid({ cfAccountId, cfApiToken, dbName });
  const client = createCloudflareD1Client({ cfAccountId, cfApiToken, databaseUuid });

  let result;
  if (action === "make") {
    result = await runMake(
      {
        label: process.env.TEST_SEAT_LABEL,
        plan: process.env.TEST_SEAT_PLAN,
        codeSha256Hex: process.env.TEST_SEAT_CODE_SHA256,
        actor,
      },
      client,
    );
  } else if (action === "set-plan") {
    result = await runSetPlan(
      {
        accountId: process.env.TEST_SEAT_ACCOUNT_ID,
        plan: process.env.TEST_SEAT_PLAN,
        actor,
      },
      client,
    );
  } else {
    result = await runRevoke(
      {
        accountId: process.env.TEST_SEAT_ACCOUNT_ID,
        actor,
        brainUrl: process.env.TAMMA_BRAIN_URL,
        brainToken: process.env.TAMMA_BRAIN_ADMIN_TOKEN,
      },
      client,
    );
    if (!result.brain_notified) {
      console.log("::warning::D1 revocation succeeded, but tamma-brain erasure is pending; the hourly cron will retry.");
    }
  }

  writeStepSummary(process.env.GITHUB_STEP_SUMMARY, result);
  console.log(JSON.stringify(result, null, 2));
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    const msg = err instanceof Error ? err.message : "Test seat operation failed";
    console.error(`::error::${msg}`);
    process.exit(1);
  });
}
