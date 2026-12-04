/**
 * Self-service data export and account deletion (GDPR Art. 15/17/20,
 * CCPA right to know / delete).
 *
 * Deletion is immediate in D1: deleting the `users` row cascades to the
 * account, login methods, sessions, device-flow requests and devices.
 * Magic-link rows (keyed by email, no foreign key) are deleted explicitly.
 * Work on other systems is queued in `erasure_jobs` (opaque ids only) and
 * retried by the hourly cron until it succeeds:
 *   - tamma-brain: revoke every device, then erase the seat (gateway device
 *     keys + the Tamma AI Lite Durable Object);
 *   - Stripe: delete the customer (cancels its subscriptions).
 */
import { loadDoc, type ActionLevelsDoc } from "./action-levels";
import { waitUntil, type Ctx, type SessionUser } from "../context";
import type { Env } from "../env";
import { brainEraseSeat, notifyBrainRevoke } from "./brain";
import { randomId } from "./crypto";
import { StripeError, stripeDelete } from "./stripe";

/** After this many hourly attempts (~7 days) a job is retried daily and logged as stuck each time. */
export const MAX_ERASURE_ATTEMPTS = 168;
const DAY_MS = 24 * 60 * 60 * 1000;

/** The person whose data is exported or deleted: the signed-in user, or one an operator looked up. */
export type ErasureSubject = Pick<SessionUser, "userId" | "accountId" | "email" | "seatTier">;

/** Look a person up by email for an operator-handled privacy request. */
export async function findSubjectByEmail(env: Env, email: string): Promise<ErasureSubject | null> {
  const row = await env.DB.prepare(
    `SELECT u.id AS user_id, u.email AS email, a.id AS account_id, a.seat_tier AS seat_tier
       FROM users u JOIN accounts a ON a.owner_user_id = u.id
      WHERE u.email = ? LIMIT 1`,
  )
    .bind(email.trim().toLowerCase())
    .first<{ user_id: string; email: string; account_id: string; seat_tier: SessionUser["seatTier"] }>();
  return row ? { userId: row.user_id, accountId: row.account_id, email: row.email, seatTier: row.seat_tier } : null;
}

export interface AccountExport {
  format: "tamma-desktop-account-export";
  version: 1;
  exported_at: string;
  user: { id: string; email: string; email_verified_at: string | null; display_name: string | null; avatar_url: string | null; created_at: string; updated_at: string };
  /** Ways you sign in. `subject` is the provider's id for you (GitHub user id, the sign-in service's id, Google `sub`, or the email address). */
  login_methods: Array<{ kind: string; issuer: string; subject: string; email: string | null; created_at: string; last_used_at: string | null }>;
  account: {
    id: string;
    seat_tier: string;
    tamma_ai_enabled: boolean;
    stripe_customer_id: string | null;
    stripe_subscription_id: string | null;
    subscription_status: string | null;
    current_period_end: string | null;
    created_at: string;
  };
  devices: Array<{ device_id: string; label: string | null; key_thumbprint: string; last_seen_at: string | null; created_at: string; revoked_at: string | null }>;
  /** Device sign-in requests you approved, kept until a day after they expire. */
  device_sign_in_requests: Array<{ device_id: string; label: string | null; key_thumbprint: string; status: string; created_at: string; expires_at: string }>;
  /** Sign-in links sent to your email, kept until a day after they expire (only their times; the link is never stored, only a hash). */
  sign_in_links: Array<{ created_at: string; expires_at: string; used_at: string | null }>;
  active_sessions: number;
  /** Your action-level overrides, MCP tool labels and tutorial completion, with every change you made. */
  action_levels: {
    document: ActionLevelsDoc;
    history: Array<{ revision: number; kind: string; subject: string; old_value: string | null; new_value: string | null; set_on: string; device_id: string | null; created_at: string }>;
  };
  notes: string[];
}

const iso = (ms: number | null | undefined): string | null => (typeof ms === "number" ? new Date(ms).toISOString() : null);

/** Everything this service holds about the signed-in person, as JSON. Never includes hashes, tokens or secrets. */
export async function buildAccountExport(c: Ctx, s: ErasureSubject): Promise<AccountExport> {
  const db = c.env.DB;
  const user = await db
    .prepare("SELECT id, email, email_verified_at, display_name, avatar_url, created_at, updated_at FROM users WHERE id = ?")
    .bind(s.userId)
    .first<{ id: string; email: string; email_verified_at: number | null; display_name: string | null; avatar_url: string | null; created_at: number; updated_at: number }>();
  const account = await db
    .prepare(
      "SELECT id, seat_tier, tamma_ai_enabled, stripe_customer_id, stripe_subscription_id, subscription_status, current_period_end, created_at FROM accounts WHERE id = ?",
    )
    .bind(s.accountId)
    .first<{ id: string; seat_tier: string; tamma_ai_enabled: number; stripe_customer_id: string | null; stripe_subscription_id: string | null; subscription_status: string | null; current_period_end: number | null; created_at: number }>();
  const { results: deviceRequests } = await db
    .prepare(
      "SELECT device_id, label, key_thumbprint, status, created_at, expires_at FROM device_auth_requests WHERE approved_user_id = ? ORDER BY created_at",
    )
    .bind(s.userId)
    .all<{ device_id: string; label: string | null; key_thumbprint: string; status: string; created_at: number; expires_at: number }>();
  const { results: links } = await db
    .prepare("SELECT created_at, expires_at, consumed_at FROM magic_links WHERE email = ? ORDER BY created_at")
    .bind(user?.email ?? s.email)
    .all<{ created_at: number; expires_at: number; consumed_at: number | null }>();
  const { results: methods } = await db
    .prepare("SELECT kind, issuer, subject, email, created_at, last_used_at FROM login_methods WHERE user_id = ? ORDER BY created_at, id")
    .bind(s.userId)
    .all<{ kind: string; issuer: string; subject: string; email: string | null; created_at: number; last_used_at: number | null }>();
  const { results: devices } = await db
    .prepare(
      "SELECT device_id, label, key_thumbprint, last_seen_at, created_at, revoked_at FROM desktop_devices WHERE user_id = ? ORDER BY created_at",
    )
    .bind(s.userId)
    .all<{ device_id: string; label: string | null; key_thumbprint: string; last_seen_at: number | null; created_at: number; revoked_at: number | null }>();
  const actionLevels = await loadDoc(db, s.accountId);
  const { results: actionLevelEvents } = await db
    .prepare(
      "SELECT revision, kind, subject, old_value, new_value, set_on, device_id, created_at FROM action_level_events WHERE account_id = ? ORDER BY created_at, revision",
    )
    .bind(s.accountId)
    .all<{ revision: number; kind: string; subject: string; old_value: string | null; new_value: string | null; set_on: string; device_id: string | null; created_at: number }>();
  const sessions = await db
    .prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND expires_at > ?")
    .bind(s.userId, c.var.deps.now())
    .first<{ n: number }>();

  return {
    format: "tamma-desktop-account-export",
    version: 1,
    exported_at: new Date(c.var.deps.now()).toISOString(),
    user: {
      id: s.userId,
      email: user?.email ?? s.email,
      email_verified_at: iso(user?.email_verified_at),
      display_name: user?.display_name ?? null,
      avatar_url: user?.avatar_url ?? null,
      created_at: iso(user?.created_at) ?? "",
      updated_at: iso(user?.updated_at) ?? "",
    },
    login_methods: methods.map((m) => ({ ...m, created_at: iso(m.created_at) ?? "", last_used_at: iso(m.last_used_at) })),
    account: {
      id: s.accountId,
      seat_tier: account?.seat_tier ?? s.seatTier,
      // Stored D1 billing flag (`accounts.tamma_ai_enabled`), separate from effective Lite/beta JWT claims.
      tamma_ai_enabled: (account?.tamma_ai_enabled ?? 0) === 1,
      stripe_customer_id: account?.stripe_customer_id ?? null,
      stripe_subscription_id: account?.stripe_subscription_id ?? null,
      subscription_status: account?.subscription_status ?? null,
      current_period_end: iso(account?.current_period_end),
      created_at: iso(account?.created_at) ?? "",
    },
    devices: devices.map((d) => ({
      device_id: d.device_id,
      label: d.label,
      key_thumbprint: d.key_thumbprint,
      last_seen_at: iso(d.last_seen_at),
      created_at: iso(d.created_at) ?? "",
      revoked_at: iso(d.revoked_at),
    })),
    device_sign_in_requests: deviceRequests.map((r) => ({
      device_id: r.device_id,
      label: r.label,
      key_thumbprint: r.key_thumbprint,
      status: r.status,
      created_at: iso(r.created_at) ?? "",
      expires_at: iso(r.expires_at) ?? "",
    })),
    sign_in_links: links.map((l) => ({ created_at: iso(l.created_at) ?? "", expires_at: iso(l.expires_at) ?? "", used_at: iso(l.consumed_at) })),
    active_sessions: sessions?.n ?? 0,
    action_levels: {
      document: actionLevels,
      history: actionLevelEvents.map((e) => ({ ...e, created_at: iso(e.created_at) ?? "" })),
    },
    notes: [
      "Payment details are held by Stripe, not by Tamma. Use 'Manage billing' to see invoices.",
      "Tamma AI only receives run metadata from Tamma Desktop (never code), keeps it for at most 48 hours, and is cleared when the account is deleted. It is not stored here.",
      "Privacy policy: https://tamma.dev/privacy",
    ],
  };
}

/**
 * Delete the signed-in person's account now. D1 data is gone when this
 * returns; tamma-brain and Stripe clean-up is queued and attempted at once.
 */
export async function deleteAccount(c: Ctx, s: ErasureSubject): Promise<void> {
  const db = c.env.DB;
  const now = c.var.deps.now();
  const { results: devices } = await db
    .prepare("SELECT device_id FROM desktop_devices WHERE user_id = ?")
    .bind(s.userId)
    .all<{ device_id: string }>();
  const jobId = randomId("erase");
  const userEmail = await db.prepare("SELECT email FROM users WHERE id = ?").bind(s.userId).first<{ email: string }>();

  await db.batch([
    db
      .prepare(
        // The Stripe customer id is read inside the batch, so a checkout
        // webhook that links a customer just before deletion is not missed.
        `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, (SELECT stripe_customer_id FROM accounts WHERE id = ?), ?, ?)`,
      )
      .bind(jobId, s.accountId, s.userId, JSON.stringify(devices.map((d) => d.device_id)), s.accountId, now, now),
    db.prepare("DELETE FROM magic_links WHERE email = ?").bind(userEmail?.email ?? s.email),
    // The account row references the user (owner_user_id ON DELETE CASCADE);
    // deleting the user removes accounts, identities, sessions, devices and
    // device-flow requests in one statement.
    db.prepare("DELETE FROM users WHERE id = ?").bind(s.userId),
  ]);

  // Best effort right away; the cron retries anything left.
  await waitUntil(c, runErasureJob(c.env, c.var.deps.fetch, jobId, now));
}

interface ErasureJobRow {
  id: string;
  tenant_id: string;
  seat_id: string;
  device_ids: string;
  stripe_customer_id: string | null;
  brain_done: number;
  stripe_done: number;
  /** 1: revoke the devices, then erase the seat. 0: revoke the devices only. */
  erase_seat: number;
  attempts: number;
}

/** Run one queued erasure job. Deletes the row once every step has succeeded. */
export async function runErasureJob(env: Env, fetchImpl: typeof fetch, jobId: string, now: number): Promise<boolean> {
  const job = await env.DB.prepare("SELECT * FROM erasure_jobs WHERE id = ?").bind(jobId).first<ErasureJobRow>();
  if (!job) return true;
  let brainDone = job.brain_done === 1;
  let stripeDone = job.stripe_done === 1;
  const errors: string[] = [];

  let deviceIds: string[] = [];
  try {
    const parsed: unknown = JSON.parse(job.device_ids);
    deviceIds = Array.isArray(parsed) ? parsed.filter((d): d is string => typeof d === "string") : [];
  } catch {
    deviceIds = [];
  }
  if (!brainDone && (!job.tenant_id || !job.seat_id)) brainDone = true;
  if (!brainDone) {
    // Only the revocations that failed are kept for the next try.
    const failed: string[] = [];
    for (const deviceId of deviceIds) {
      const ok = await notifyBrainRevoke(env, fetchImpl, { tenantId: job.tenant_id, seatId: job.seat_id, deviceId });
      if (!ok) failed.push(deviceId);
    }
    deviceIds = failed;
    if (job.erase_seat === 1) {
      // Erasing the seat removes its device keys too.
      brainDone = (await brainEraseSeat(env, fetchImpl, { tenantId: job.tenant_id, seatId: job.seat_id })) === "done";
      if (!brainDone) errors.push("brain");
    } else {
      // A suspension or sign-out: the devices only, never the seat.
      brainDone = failed.length === 0;
      if (!brainDone) errors.push("brain_revoke");
    }
  }

  if (!stripeDone) {
    if (!job.stripe_customer_id) {
      stripeDone = true;
    } else if (!env.STRIPE_SECRET_KEY) {
      errors.push("stripe_unconfigured");
    } else {
      try {
        await stripeDelete(fetchImpl, env.STRIPE_SECRET_KEY, `/v1/customers/${encodeURIComponent(job.stripe_customer_id)}`);
        stripeDone = true;
      } catch (e) {
        errors.push(e instanceof StripeError ? `stripe_${e.status}` : "stripe");
      }
    }
  }

  if (brainDone && stripeDone) {
    await env.DB.prepare("DELETE FROM erasure_jobs WHERE id = ?").bind(job.id).run();
    return true;
  }
  const attempts = job.attempts + 1;
  await env.DB.prepare(
    "UPDATE erasure_jobs SET brain_done = ?, stripe_done = ?, device_ids = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ?",
  )
    .bind(brainDone ? 1 : 0, stripeDone ? 1 : 0, JSON.stringify(deviceIds), attempts, errors.join(","), now, job.id)
    .run();
  if (attempts >= MAX_ERASURE_ATTEMPTS) {
    console.error(`ERASURE.JOB.STUCK job=${job.id} attempts=${attempts} errors=${errors.join(",")}: needs an operator (retried daily)`);
  }
  return false;
}

/**
 * Queue deletion of a Stripe customer whose account no longer exists (e.g. a
 * checkout that completed after the account was deleted).
 */
export async function enqueueStripeCustomerErasure(env: Env, customerId: string, now: number): Promise<string> {
  const id = randomId("erase");
  await env.DB.prepare(
    `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, brain_done, created_at, updated_at)
     VALUES (?, '', '', '[]', ?, 1, ?, ?)`,
  )
    .bind(id, customerId, now, now)
    .run();
  return id;
}

/**
 * Hourly: retry pending erasure jobs, least recently tried first, so a job
 * that keeps failing never starves newer ones. After MAX_ERASURE_ATTEMPTS a
 * job is retried once a day (and logged as stuck each time) instead of hourly.
 */
export async function processErasureJobs(env: Env, fetchImpl: typeof fetch, now: number): Promise<void> {
  const { results } = await env.DB.prepare(
    `SELECT id FROM erasure_jobs
      WHERE attempts < ? OR updated_at <= ?
      ORDER BY updated_at LIMIT 100`,
  )
    .bind(MAX_ERASURE_ATTEMPTS, now - DAY_MS)
    .all<{ id: string }>();
  for (const r of results) await runErasureJob(env, fetchImpl, r.id, now);
}
