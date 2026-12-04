#!/usr/bin/env node
/**
 * Fail-closed Cloudflare D1 HTTP API operations for GitHub Actions test-seat workflows:
 *   - make:     create a test seat + store SHA-256(enrollment_code) in one atomic D1 `batch`
 *   - set-plan: update a live test seat's plan ('free' | 'paid') in one atomic D1 `batch`
 *   - revoke:   revoke a test seat, devices/codes/sessions, and queue erasure_jobs in one atomic D1 `batch`, then notify tamma-brain
 *
 * Security invariants:
 *   - Never accepts or logs plaintext `tse_` enrollment codes (only lowercase 64-char hex SHA-256).
 *   - Converts lowercase hex SHA-256 -> unpadded 43-char base64url to match `sha256B64url(code)`.
 *   - Uses Cloudflare D1 REST `/query` with transactional `{"batch":[...]}` and string `params`
 *     per the D1 REST OpenAPI schema (no SQL interpolation, no DB-blocking `/import`).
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
 * Coerce bound parameters to strings per Cloudflare D1 REST `/query` OpenAPI schema (`params: string[]`).
 * Callers must use literal `NULL` in SQL rather than binding `null`/`undefined`.
 */
export function stringifyParams(params = []) {
  if (!Array.isArray(params)) throw new Error("D1 params must be an array");
  return params.map((p) => {
    if (typeof p === "string") return p;
    if (typeof p === "number" && Number.isSafeInteger(p)) return String(p);
    throw new Error("D1 REST params must be strings or safe integers (use SQL NULL for null values)");
  });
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
 * Create a D1 client over `POST /accounts/{account_id}/d1/database/{uuid}/query`:
 *   - `query(sql, params)`: executes one parameterized statement (`{ sql, params: string[] }`)
 *   - `batch(statements)`: executes all statements atomically in one D1 transaction (`{ batch: [...] }`)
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

  async function postQuery(payload, expectedCount) {
    let res;
    try {
      res = await fetchImpl(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cfApiToken.trim()}`,
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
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
    if (!body || body.success !== true || !Array.isArray(body.result) || body.result.length < expectedCount) {
      throw new Error("Cloudflare D1 query reported failure");
    }
    const out = [];
    for (let i = 0; i < expectedCount; i++) {
      const item = body.result[i];
      if (!item || item.success !== true) {
        throw new Error("Cloudflare D1 statement failed");
      }
      out.push({
        results: Array.isArray(item.results) ? item.results : [],
        changes: Number(item.meta?.changes ?? 0),
      });
    }
    return out;
  }

  return {
    databaseUuid,
    async query(sql, params = []) {
      const [first] = await postQuery({ sql, params: stringifyParams(params) }, 1);
      return first;
    },
    async batch(statements) {
      if (!Array.isArray(statements) || statements.length === 0) {
        throw new Error("D1 batch must contain at least one statement");
      }
      const batch = statements.map((s) => ({
        sql: s.sql,
        params: stringifyParams(s.params ?? []),
      }));
      return postQuery({ batch }, batch.length);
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
 * Create a test seat, its enrollment code hash, and both audit events in ONE
 * atomic D1 `batch` transaction. If any statement fails, D1 rolls back the entire batch.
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

  const nowStr = String(now);
  const expiresStr = String(expiresAtMs);
  const aiStr = String(ent.tammaAiEnabled);

  await client.batch([
    {
      sql: "INSERT INTO users (id, email, email_verified_at, display_name, avatar_url, created_at, updated_at) VALUES (?, ?, NULL, ?, NULL, ?, ?)",
      params: [seatId, email, validLabel, nowStr, nowStr],
    },
    {
      sql: "INSERT INTO accounts (id, owner_user_id, seat_tier, tamma_ai_enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
      params: [accountId, seatId, ent.seatTier, aiStr, nowStr, nowStr],
    },
    {
      sql: "INSERT INTO test_seats (account_id, user_id, label, plan, created_by, revoked_at, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?)",
      params: [accountId, seatId, validLabel, validPlan, createdBy, nowStr],
    },
    {
      sql: "INSERT INTO test_seat_enrollment_codes (code_hash, account_id, created_by, expires_at, used_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
      params: [codeHash, accountId, createdBy, expiresStr, nowStr],
    },
    {
      sql: "INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (?, ?, 'created', ?, NULL, ?, ?)",
      params: [createdEventId, accountId, createdBy, validPlan, nowStr],
    },
    {
      sql: "INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at) VALUES (?, ?, 'code_issued', ?, NULL, NULL, ?)",
      params: [codeEventId, accountId, createdBy, nowStr],
    },
  ]);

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
 * Update a live test seat's plan and audit event in ONE atomic D1 `batch`
 * transaction. Concurrent `set-plan` calls serialize cleanly and a missing or
 * revoked seat fails closed (`meta.changes === 0`).
 */
export async function runSetPlan(opts, client) {
  const validAccountId = validateAccountId(opts.accountId);
  const validPlan = validatePlan(opts.plan);
  const actorId = formatWorkflowActor(opts.actor);
  const now = assertTimestamp(opts.now ?? Date.now());
  const eventId = validateAccountId(opts.eventId ?? randomId("tse"));
  const ent = planEntitlement(validPlan);

  const nowStr = String(now);
  const aiStr = String(ent.tammaAiEnabled);

  const results = await client.batch([
    {
      sql: "UPDATE test_seats SET plan = ? WHERE account_id = ? AND revoked_at IS NULL",
      params: [validPlan, validAccountId],
    },
    {
      sql: `UPDATE accounts SET seat_tier = ?, tamma_ai_enabled = ?, updated_at = ?
             WHERE id = ? AND EXISTS (SELECT 1 FROM test_seats WHERE account_id = ? AND revoked_at IS NULL)`,
      params: [ent.seatTier, aiStr, nowStr, validAccountId, validAccountId],
    },
    {
      sql: `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at)
            SELECT ?, account_id, 'plan_set', ?, NULL, ?, ?
              FROM test_seats WHERE account_id = ? AND revoked_at IS NULL`,
      params: [eventId, actorId, validPlan, nowStr, validAccountId],
    },
    {
      sql: "SELECT account_id, user_id FROM test_seats WHERE account_id = ? AND revoked_at IS NULL LIMIT 1",
      params: [validAccountId],
    },
  ]);

  const seatUpdate = results[0];
  const acctUpdate = results[1];
  const seat = results[3]?.results?.[0];
  if (
    !seatUpdate ||
    seatUpdate.changes === 0 ||
    !acctUpdate ||
    acctUpdate.changes === 0 ||
    !seat ||
    typeof seat.account_id !== "string" ||
    typeof seat.user_id !== "string"
  ) {
    throw new Error("Test seat not found or already revoked");
  }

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
 * Revoke a test seat, its devices/codes/sessions/device-auth requests, queue
 * `erasure_jobs`, and log the `revoked` event in ONE atomic D1 `batch`
 * transaction. Notifies `tamma-brain` only after the atomic batch succeeds, and
 * deletes `erasure_jobs` only when `tamma-brain` confirms `logged: true`.
 */
export async function runRevoke(opts, client, fetchImpl = fetch) {
  const validAccountId = validateAccountId(opts.accountId);
  const actorId = formatWorkflowActor(opts.actor);
  const now = assertTimestamp(opts.now ?? Date.now());
  const jobId = validateAccountId(opts.jobId ?? randomId("erase"));
  const eventId = validateAccountId(opts.eventId ?? randomId("tse"));

  const [seatLookup, deviceLookup] = await client.batch([
    {
      sql: "SELECT account_id, user_id, revoked_at FROM test_seats WHERE account_id = ? LIMIT 1",
      params: [validAccountId],
    },
    {
      sql: "SELECT device_id, revoked_at FROM desktop_devices WHERE account_id = ?",
      params: [validAccountId],
    },
  ]);

  const seat = seatLookup?.results?.[0];
  if (!seat || typeof seat.account_id !== "string" || typeof seat.user_id !== "string") {
    throw new Error("Test seat not found");
  }
  const dbAccountId = seat.account_id;
  const dbSeatId = seat.user_id;

  const deviceIds = (deviceLookup?.results ?? [])
    .map((d) => d.device_id)
    .filter((id) => typeof id === "string" && isValidId(id));

  const nowStr = String(now);
  let alreadyRevoked = seat.revoked_at !== null && seat.revoked_at !== undefined;
  let devicesRevoked = 0;
  let erasureJobInserted = false;

  if (alreadyRevoked) {
    const cleanupResults = await client.batch([
      {
        sql: "UPDATE desktop_devices SET revoked_at = COALESCE(revoked_at, ?), refresh_token_hash = NULL WHERE account_id = ? AND (revoked_at IS NULL OR refresh_token_hash IS NOT NULL)",
        params: [nowStr, dbAccountId],
      },
      {
        sql: "DELETE FROM test_seat_enrollment_codes WHERE account_id = ?",
        params: [dbAccountId],
      },
      {
        sql: "DELETE FROM sessions WHERE user_id = ? OR account_id = ?",
        params: [dbSeatId, dbAccountId],
      },
      {
        sql: "DELETE FROM device_auth_requests WHERE approved_account_id = ?",
        params: [dbAccountId],
      },
      {
        sql: "SELECT 1 AS present FROM test_seats WHERE account_id = ? LIMIT 1",
        params: [dbAccountId],
      },
    ]);
    if ((cleanupResults[4]?.results?.length ?? 0) === 0) {
      throw new Error("Test seat not found");
    }
    devicesRevoked = cleanupResults[0]?.changes ?? 0;
  } else {
    const revokeResults = await client.batch([
      {
        sql: "UPDATE test_seats SET revoked_at = ?, revoked_by = ? WHERE account_id = ? AND revoked_at IS NULL",
        params: [nowStr, actorId, dbAccountId],
      },
      {
        sql: "UPDATE desktop_devices SET revoked_at = COALESCE(revoked_at, ?), refresh_token_hash = NULL WHERE account_id = ? AND (revoked_at IS NULL OR refresh_token_hash IS NOT NULL)",
        params: [nowStr, dbAccountId],
      },
      {
        sql: "DELETE FROM test_seat_enrollment_codes WHERE account_id = ?",
        params: [dbAccountId],
      },
      {
        sql: "DELETE FROM sessions WHERE user_id = ? OR account_id = ?",
        params: [dbSeatId, dbAccountId],
      },
      {
        sql: "DELETE FROM device_auth_requests WHERE approved_account_id = ?",
        params: [dbAccountId],
      },
      {
        sql: `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, created_at, updated_at)
              SELECT ?, account_id, user_id, ?, NULL, ?, ?
                FROM test_seats WHERE account_id = ? AND revoked_at = ?`,
        params: [jobId, JSON.stringify(deviceIds), nowStr, nowStr, dbAccountId, nowStr],
      },
      {
        sql: `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at)
              SELECT ?, account_id, 'revoked', ?, NULL, NULL, ?
                FROM test_seats WHERE account_id = ? AND revoked_at = ?`,
        params: [eventId, actorId, nowStr, dbAccountId, nowStr],
      },
      {
        sql: "SELECT 1 AS present FROM test_seats WHERE account_id = ? LIMIT 1",
        params: [dbAccountId],
      },
    ]);

    const seatUpdated = (revokeResults[0]?.changes ?? 0) > 0;
    const seatStillPresent = (revokeResults[7]?.results?.length ?? 0) > 0;
    if (!seatUpdated && !seatStillPresent) {
      throw new Error("Test seat not found");
    }
    alreadyRevoked = !seatUpdated;
    devicesRevoked = revokeResults[1]?.changes ?? 0;
    erasureJobInserted = (revokeResults[5]?.changes ?? 0) > 0;
  }

  const brain = await notifyBrainForRevoke({
    brainUrl: opts.brainUrl,
    brainToken: opts.brainToken,
    accountId: dbAccountId,
    seatId: dbSeatId,
    deviceIds,
    fetchImpl,
  });

  if (erasureJobInserted) {
    if (brain.brainNotified) {
      await client.query("DELETE FROM erasure_jobs WHERE id = ?", [jobId]);
    } else {
      await client.query(
        "UPDATE erasure_jobs SET device_ids = ?, attempts = attempts + 1, last_error = ?, updated_at = ? WHERE id = ?",
        [JSON.stringify(brain.failedDeviceIds), brain.reason ?? "brain", nowStr, jobId],
      );
    }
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
