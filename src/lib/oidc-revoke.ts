/**
 * Ending a person's access at once, when the sign-in service says their
 * identity was disabled, deleted or signed out (account events and
 * back-channel logout, src/routes/oidc-events.ts).
 *
 * In one batch: every browser session is deleted, every Desktop device is
 * revoked (its refresh token is cleared, so no new seat can be minted), and
 * approved-but-unused device sign-ins are denied. tamma-brain is then told to
 * revoke each device and erase the seat; that work is queued in
 * `erasure_jobs` (opaque ids only, no Stripe step) and retried by the hourly
 * cron until it succeeds, exactly like account deletion.
 *
 * Seats already issued expire on their own short lifetime; the refusal of
 * device refresh while the identity is disabled is the fallback.
 */
import { waitUntil, type Ctx } from "../context";
import { randomId } from "./crypto";
import { runErasureJob } from "./erasure";

export interface RevokeOutcome {
  sessions: number;
  devices: number;
}

export async function revokeUserAccess(c: Ctx, userId: string): Promise<RevokeOutcome> {
  const db = c.env.DB;
  const now = c.var.deps.now();
  const account = await db.prepare("SELECT id FROM accounts WHERE owner_user_id = ?").bind(userId).first<{ id: string }>();
  if (!account) return { sessions: 0, devices: 0 };
  const { results: devices } = await db
    .prepare("SELECT device_id FROM desktop_devices WHERE user_id = ? AND revoked_at IS NULL")
    .bind(userId)
    .all<{ device_id: string }>();
  const jobId = randomId("erase");
  const [sessions, revoked] = await db.batch([
    db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId),
    db.prepare("UPDATE desktop_devices SET revoked_at = ?, refresh_token_hash = NULL WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId),
    db.prepare("UPDATE device_auth_requests SET status = 'denied' WHERE approved_user_id = ? AND status = 'approved'").bind(userId),
    db
      .prepare(
        `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, stripe_done, created_at, updated_at)
         VALUES (?, ?, ?, ?, NULL, 1, ?, ?)`,
      )
      .bind(jobId, account.id, userId, JSON.stringify(devices.map((d) => d.device_id)), now, now),
  ]);
  // Best effort right away; the cron retries anything left.
  await waitUntil(c, runErasureJob(c.env, c.var.deps.fetch, jobId, now));
  return { sessions: sessions?.meta?.changes ?? 0, devices: revoked?.meta?.changes ?? 0 };
}
