/**
 * Test seats: seats the platform owner makes for benchmarks, with no sign-in
 * method behind them. Contract: docs/TEST-SEATS.md.
 *
 * - Only a platform admin (`ADMIN_EMAILS`) can make, re-plan or revoke one,
 *   and issuing an enrollment code also needs a fresh sign-in.
 * - The seat signs in only with a one-time enrollment code (256 bits, 15
 *   minutes, single use, stored as SHA-256 only) presented together with a
 *   proof signed by the device key it binds.
 * - Its plan ('free' | 'paid') comes only from `test_seats.plan`: Stripe and
 *   the beta program never change it.
 * - Its seat tokens carry `test_seat: true`, so tamma-brain marks its events,
 *   rate-limits it harder and keeps it out of analytics.
 * - Revoking it ends every device, refresh value and session at once and
 *   erases the seat in tamma-brain (retried by the hourly cron).
 */
import type { Ctx } from "../context";
import { waitUntil } from "../context";
import type { Db, SeatTier } from "../env";
import { randomId, randomToken, sha256B64url } from "./crypto";
import { notifyBrainRevoke } from "./brain";
import { runErasureJob } from "./erasure";

export type TestSeatPlan = "free" | "paid";

/** How long an enrollment code works. */
export const ENROLLMENT_CODE_TTL_MS = 15 * 60 * 1000;
/** Prefix of an enrollment code, so it is recognisable (and greppable by secret scanners). */
export const ENROLLMENT_CODE_PREFIX = "tse_";
/** Shortest gap between two refreshes of a test seat's device. */
export const TEST_SEAT_REFRESH_MIN_INTERVAL_MS = 10_000;
/** Domain of a test seat's placeholder email: reserved, never deliverable (RFC 2606). */
export const TEST_SEAT_EMAIL_DOMAIN = "test-seat.invalid";

export type TestSeatEventKind = "created" | "plan_set" | "code_issued" | "enrolled" | "enroll_refused" | "revoked";

export interface TestSeatRow {
  account_id: string;
  user_id: string;
  label: string;
  plan: TestSeatPlan;
  created_by: string;
  revoked_at: number | null;
  revoked_by: string | null;
  created_at: number;
}

export function isTestSeatPlan(v: unknown): v is TestSeatPlan {
  return v === "free" || v === "paid";
}

/** What a test seat's plan entitles it to. Never touched by Stripe or the beta program. */
export function planEntitlement(plan: TestSeatPlan): { seatTier: SeatTier; tammaAiEnabled: boolean } {
  return plan === "paid" ? { seatTier: "pro", tammaAiEnabled: true } : { seatTier: "free", tammaAiEnabled: false };
}

export function isEnrollmentCode(v: unknown): v is string {
  if (typeof v !== "string" || v.length !== ENROLLMENT_CODE_PREFIX.length + 43) return false;
  if (!v.startsWith(ENROLLMENT_CODE_PREFIX)) return false;
  for (let i = ENROLLMENT_CODE_PREFIX.length; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95;
    if (!ok) return false;
  }
  return true;
}

export async function testSeatOfAccount(db: Db, accountId: string): Promise<TestSeatRow | null> {
  return db.prepare("SELECT * FROM test_seats WHERE account_id = ?").bind(accountId).first<TestSeatRow>();
}

export async function isTestSeatUser(db: Db, userId: string): Promise<boolean> {
  const row = await db.prepare("SELECT 1 AS one FROM test_seats WHERE user_id = ?").bind(userId).first<{ one: number }>();
  return row !== null;
}

export async function recordTestSeatEvent(
  db: Db,
  e: { accountId: string; kind: TestSeatEventKind; now: number; actorUserId?: string | null; deviceId?: string | null; detail?: string | null },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO test_seat_events (id, account_id, kind, actor_user_id, device_id, detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(randomId("tse"), e.accountId, e.kind, e.actorUserId ?? null, e.deviceId ?? null, e.detail ?? null, e.now)
    .run();
}

/** Make a test seat: a user with no sign-in method, its account and the test-seat row, in one batch. */
export async function createTestSeat(
  db: Db,
  input: { label: string; plan: TestSeatPlan; createdBy: string; now: number },
): Promise<{ accountId: string; userId: string }> {
  const userId = randomId("usr");
  const accountId = randomId("acct");
  const ent = planEntitlement(input.plan);
  // A random, reserved-domain address satisfies `users.email NOT NULL UNIQUE`
  // and can never receive a sign-in link. It is never shown or logged.
  const email = `${userId}@${TEST_SEAT_EMAIL_DOMAIN}`;
  await db.batch([
    db
      .prepare("INSERT INTO users (id, email, email_verified_at, display_name, avatar_url, created_at, updated_at) VALUES (?, ?, NULL, ?, NULL, ?, ?)")
      .bind(userId, email, input.label, input.now, input.now),
    db
      .prepare("INSERT INTO accounts (id, owner_user_id, seat_tier, tamma_ai_enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(accountId, userId, ent.seatTier, ent.tammaAiEnabled ? 1 : 0, input.now, input.now),
    db
      .prepare("INSERT INTO test_seats (account_id, user_id, label, plan, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(accountId, userId, input.label, input.plan, input.createdBy, input.now),
  ]);
  await recordTestSeatEvent(db, { accountId, kind: "created", now: input.now, actorUserId: input.createdBy, detail: input.plan });
  return { accountId, userId };
}

/** Change a live test seat's plan. Takes effect at the device's next refresh. */
export async function setTestSeatPlan(db: Db, accountId: string, plan: TestSeatPlan, actor: string, now: number): Promise<boolean> {
  const ent = planEntitlement(plan);
  const res = await db.batch([
    db.prepare("UPDATE test_seats SET plan = ? WHERE account_id = ? AND revoked_at IS NULL").bind(plan, accountId),
    db
      .prepare(
        `UPDATE accounts SET seat_tier = ?, tamma_ai_enabled = ?, updated_at = ?
          WHERE id = ? AND EXISTS (SELECT 1 FROM test_seats WHERE account_id = ? AND revoked_at IS NULL)`,
      )
      .bind(ent.seatTier, ent.tammaAiEnabled ? 1 : 0, now, accountId, accountId),
  ]);
  const changed = (res[0]?.meta?.changes ?? 0) > 0;
  if (changed) await recordTestSeatEvent(db, { accountId, kind: "plan_set", now, actorUserId: actor, detail: plan });
  return changed;
}

/**
 * Issue a one-time enrollment code for a live test seat. Any older unused
 * code of the seat stops working. Returns the code (shown once) or null if
 * the seat is unknown or revoked.
 */
export async function issueEnrollmentCode(
  db: Db,
  accountId: string,
  actor: string,
  now: number,
): Promise<{ code: string; expiresAtMs: number } | null> {
  const seat = await testSeatOfAccount(db, accountId);
  if (!seat || seat.revoked_at !== null) return null;
  const code = `${ENROLLMENT_CODE_PREFIX}${randomToken(32)}`;
  const expiresAtMs = now + ENROLLMENT_CODE_TTL_MS;
  await db.batch([
    db.prepare("DELETE FROM test_seat_enrollment_codes WHERE account_id = ? AND used_at IS NULL").bind(accountId),
    db
      .prepare("INSERT INTO test_seat_enrollment_codes (code_hash, account_id, created_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(await sha256B64url(code), accountId, actor, expiresAtMs, now),
  ]);
  await recordTestSeatEvent(db, { accountId, kind: "code_issued", now, actorUserId: actor });
  return { code, expiresAtMs };
}

/**
 * Revoke a test seat for good: its devices and refresh values stop at once,
 * its codes and any session are deleted, and tamma-brain is told to revoke
 * each device and erase the seat (queued as an erasure job, so the hourly
 * cron retries until tamma-brain confirms). Idempotent: revoking again
 * re-sends the tamma-brain work. Returns null for an unknown seat.
 */
export async function revokeTestSeat(
  c: Ctx,
  accountId: string,
  actor: string,
): Promise<{ devicesRevoked: number; brainNotified: boolean } | null> {
  const db = c.env.DB;
  const now = c.var.deps.now();
  const seat = await testSeatOfAccount(db, accountId);
  if (!seat) return null;
  const { results: devices } = await db
    .prepare("SELECT device_id, revoked_at FROM desktop_devices WHERE account_id = ?")
    .bind(accountId)
    .all<{ device_id: string; revoked_at: number | null }>();
  const jobId = randomId("erase");
  await db.batch([
    db
      .prepare("UPDATE test_seats SET revoked_at = COALESCE(revoked_at, ?), revoked_by = COALESCE(revoked_by, ?) WHERE account_id = ?")
      .bind(now, actor, accountId),
    db.prepare("UPDATE desktop_devices SET revoked_at = COALESCE(revoked_at, ?), refresh_token_hash = NULL WHERE account_id = ?").bind(now, accountId),
    db.prepare("DELETE FROM test_seat_enrollment_codes WHERE account_id = ?").bind(accountId),
    db.prepare("DELETE FROM sessions WHERE user_id = ? OR account_id = ?").bind(seat.user_id, accountId),
    db.prepare("DELETE FROM device_auth_requests WHERE approved_account_id = ?").bind(accountId),
    db
      .prepare(
        `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, NULL, ?, ?)`,
      )
      .bind(jobId, accountId, seat.user_id, JSON.stringify(devices.map((d) => d.device_id)), now, now),
  ]);
  await recordTestSeatEvent(db, { accountId, kind: "revoked", now, actorUserId: actor });
  // Tell tamma-brain now; the cron retries if it is unreachable.
  const brainNotified = await runErasureJob(c.env, c.var.deps.fetch, jobId, now);
  return { devicesRevoked: devices.filter((d) => d.revoked_at === null).length, brainNotified };
}

/**
 * A test seat keeps one device: enrolling a new one revokes the others (the
 * owner issued the code, so the new device is the one they meant).
 */
export async function revokeOtherDevices(c: Ctx, seat: TestSeatRow, keepDeviceId: string): Promise<void> {
  const now = c.var.deps.now();
  const { results } = await c.env.DB.prepare(
    `UPDATE desktop_devices SET revoked_at = ?, refresh_token_hash = NULL
      WHERE account_id = ? AND device_id != ? AND revoked_at IS NULL
      RETURNING device_id`,
  )
    .bind(now, seat.account_id, keepDeviceId)
    .all<{ device_id: string }>();
  for (const r of results) {
    await waitUntil(c, notifyBrainRevoke(c.env, c.var.deps.fetch, { tenantId: seat.account_id, seatId: seat.user_id, deviceId: r.device_id }));
  }
}
