/**
 * Ending a person's access at once, when the sign-in service says their
 * identity was disabled, purged or signed out (account events and
 * back-channel logout, src/routes/oidc-events.ts).
 *
 * The statements below are added to the caller's batch, so the change that
 * triggered them (an account event's `disabled_at` and `seq`) and the
 * revocation commit together or not at all: a failure leaves nothing applied
 * and the service's retry does the whole thing again.
 *
 *   - every browser session is deleted;
 *   - every Desktop device is revoked (its refresh token is cleared, so no
 *     new seat can be minted);
 *   - approved-but-unused device sign-ins are denied;
 *   - a job in `erasure_jobs` tells tamma-brain to revoke each device. Only
 *     `account-purged` (like account deletion) also erases the seat; a
 *     suspension or sign-out keeps the person's Brain data.
 *
 * tamma-brain is called only after the batch commits (`runRevokeJob`), and
 * the hourly cron retries whatever failed: only the device revocations that
 * failed, never a seat erase that wasn't asked for.
 *
 * Seats already issued expire on their own short lifetime; the refusal of
 * device refresh while the identity is disabled is the fallback.
 */
import { waitUntil, type Ctx } from "../context";
import { randomId } from "./crypto";
import { runErasureJob } from "./erasure";

type Db = Ctx["env"]["DB"];
type Statement = ReturnType<Db["prepare"]>;

export interface RevokePlan {
  /** Statements for the caller's batch, after its own. */
  statements: Statement[];
  /** The `erasure_jobs` row added, if any (run after the batch commits). */
  jobId: string | null;
}

/**
 * The revocation statements for `userId`. `guard` is an SQL condition (with
 * its bindings) that must hold when the batch runs, for example "the identity
 * is still disabled"; when it doesn't, the statements change nothing.
 */
export async function planRevoke(
  db: Db,
  userId: string,
  now: number,
  opts: { eraseSeat: boolean; guard?: { sql: string; binds: unknown[] } },
): Promise<RevokePlan> {
  const account = await db.prepare("SELECT id FROM accounts WHERE owner_user_id = ?").bind(userId).first<{ id: string }>();
  if (!account) return { statements: [], jobId: null };
  const { results: devices } = await db
    .prepare("SELECT device_id FROM desktop_devices WHERE user_id = ? AND revoked_at IS NULL")
    .bind(userId)
    .all<{ device_id: string }>();
  const guardSql = opts.guard ? ` AND ${opts.guard.sql}` : "";
  const guardBinds = opts.guard?.binds ?? [];
  const statements: Statement[] = [
    db.prepare(`DELETE FROM sessions WHERE user_id = ?${guardSql}`).bind(userId, ...guardBinds),
    db
      .prepare(`UPDATE desktop_devices SET revoked_at = ?, refresh_token_hash = NULL WHERE user_id = ? AND revoked_at IS NULL${guardSql}`)
      .bind(now, userId, ...guardBinds),
    db
      .prepare(`UPDATE device_auth_requests SET status = 'denied' WHERE approved_user_id = ? AND status = 'approved'${guardSql}`)
      .bind(userId, ...guardBinds),
  ];
  let jobId: string | null = null;
  if (devices.length > 0 || opts.eraseSeat) {
    jobId = randomId(opts.eraseSeat ? "erase" : "revoke");
    statements.push(
      db
        .prepare(
          `INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, stripe_customer_id, stripe_done, erase_seat, created_at, updated_at)
           SELECT ?, ?, ?, ?, NULL, 1, ?, ?, ? WHERE 1 = 1${guardSql}`,
        )
        .bind(jobId, account.id, userId, JSON.stringify(devices.map((d) => d.device_id)), opts.eraseSeat ? 1 : 0, now, now, ...guardBinds),
    );
  }
  return { statements, jobId };
}

/** After the batch committed: tell tamma-brain now; the cron retries what's left. */
export async function runRevokeJob(c: Ctx, jobId: string | null): Promise<void> {
  if (!jobId) return;
  await waitUntil(c, runErasureJob(c.env, c.var.deps.fetch, jobId, c.var.deps.now()));
}
