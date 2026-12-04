/**
 * Test seats (docs/TEST-SEATS.md).
 *
 * Platform admin (session + CSRF; `ADMIN_EMAILS`), under /api/v1/admin/test-seats:
 *   GET  /                                list (JSON)
 *   POST /                { label, plan } make one ('free' | 'paid')
 *   POST /:accountId/plan { plan }        change its plan
 *   POST /:accountId/enrollment-code      one-time code, shown once (also needs a fresh sign-in)
 *   POST /:accountId/revoke               revoke for good, at once
 *
 * Device, under /api/v1/test-seats:
 *   POST /enroll { enrollment_code, device_id, key_thumbprint, label? }
 *        + x-tamma-device-key / x-tamma-dpop (proof over the code)
 */
import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { isAdminSession } from "../lib/admin";
import { ctEqual, randomId, sha256B64url } from "../lib/crypto";
import { checkKeyProof, recordKeyProof } from "../lib/device-auth";
import { FRESH_SIGN_IN_WINDOW_MS } from "../lib/action-levels";
import { apiError, isFormRequest, readFields, str } from "../lib/http";
import { getKeyring } from "../lib/seat";
import { csrfOk, isFreshSignIn } from "../lib/session";
import {
  createTestSeat,
  isEnrollmentCode,
  issueEnrollmentCode,
  isTestSeatPlan,
  recordTestSeatEvent,
  revokeOtherDevices,
  revokeTestSeat,
  setTestSeatPlan,
  testSeatOfAccount,
  type TestSeatRow,
} from "../lib/test-seats";
import { isKeyThumbprint, isValidId, sanitizeLabel } from "../lib/validate";
import { TestSeatCodePage } from "../views/pages";
import { pageProps, renderPage } from "../views/render";
import { mint, newRefreshToken, REFRESH_TTL_MS, signingUnavailable, TestSeatRevokedError, type DesktopDeviceRow } from "./device";

// --- admin -------------------------------------------------------------------

export const testSeatAdminRoutes = new Hono<AppEnv>();

async function requireAdmin(c: Ctx): Promise<{ form: boolean; body: Record<string, unknown>; userId: string } | Response> {
  c.header("Cache-Control", "no-store");
  const form = isFormRequest(c);
  const session = c.var.session;
  if (!session) return form ? c.redirect("/login?next=%2Fadmin", 303) : apiError(c, 401, "unauthenticated");
  if (!isAdminSession(c.env, session)) return apiError(c, 403, "forbidden");
  const body = await readFields(c);
  if (!body) return form ? c.redirect("/admin?err=invalid_request", 303) : apiError(c, 400, "invalid_request");
  if (!csrfOk(c, session, body)) return apiError(c, 403, "csrf");
  return { form, body, userId: session.userId };
}

function done(c: Ctx, form: boolean, okCode: string, json: Record<string, unknown>) {
  return form ? c.redirect(`/admin?ok=${okCode}`, 303) : c.json(json);
}

function refused(c: Ctx, form: boolean, status: 400 | 403 | 404 | 409, code: string) {
  return form ? c.redirect(`/admin?err=${code}`, 303) : apiError(c, status, code);
}

export interface TestSeatListRow {
  account_id: string;
  seat_id: string;
  label: string;
  plan: "free" | "paid";
  created_at: number;
  revoked_at: number | null;
  active_devices: number;
  last_seen_at: number | null;
}

export async function listTestSeats(c: Ctx): Promise<TestSeatListRow[]> {
  const { results } = await c.env.DB.prepare(
    `SELECT t.account_id, t.user_id AS seat_id, t.label, t.plan, t.created_at, t.revoked_at,
            (SELECT COUNT(*) FROM desktop_devices d WHERE d.account_id = t.account_id AND d.revoked_at IS NULL) AS active_devices,
            (SELECT MAX(d.last_seen_at) FROM desktop_devices d WHERE d.account_id = t.account_id) AS last_seen_at
       FROM test_seats t
      ORDER BY t.revoked_at IS NOT NULL, t.created_at DESC
      LIMIT 50`,
  ).all<TestSeatListRow>();
  return results.map((r) => ({ ...r, active_devices: Number(r.active_devices ?? 0) }));
}

testSeatAdminRoutes.get("/", async (c) => {
  c.header("Cache-Control", "no-store");
  const session = c.var.session;
  if (!session) return apiError(c, 401, "unauthenticated");
  if (!isAdminSession(c.env, session)) return apiError(c, 403, "forbidden");
  return c.json({ test_seats: await listTestSeats(c) });
});

testSeatAdminRoutes.post("/", async (c) => {
  const gate = await requireAdmin(c);
  if (gate instanceof Response) return gate;
  const { form, body, userId } = gate;
  const label = sanitizeLabel(body.label);
  const plan = str(body.plan)?.trim();
  if (!label || !isTestSeatPlan(plan)) return refused(c, form, 400, "invalid_test_seat");
  const made = await createTestSeat(c.env.DB, { label, plan, createdBy: userId, now: c.var.deps.now() });
  return done(c, form, "test_seat_created", { account_id: made.accountId, seat_id: made.userId, plan, test_seat: true });
});

testSeatAdminRoutes.post("/:accountId/plan", async (c) => {
  const gate = await requireAdmin(c);
  if (gate instanceof Response) return gate;
  const { form, body, userId } = gate;
  const accountId = c.req.param("accountId");
  const plan = str(body.plan)?.trim();
  if (!isValidId(accountId) || !isTestSeatPlan(plan)) return refused(c, form, 400, "invalid_test_seat");
  const changed = await setTestSeatPlan(c.env.DB, accountId, plan, userId, c.var.deps.now());
  if (!changed) return refused(c, form, 404, "not_found");
  return done(c, form, "test_seat_plan_set", { account_id: accountId, plan });
});

testSeatAdminRoutes.post("/:accountId/enrollment-code", async (c) => {
  const gate = await requireAdmin(c);
  if (gate instanceof Response) return gate;
  const { form, userId } = gate;
  const accountId = c.req.param("accountId");
  if (!isValidId(accountId)) return refused(c, form, 400, "invalid_test_seat");
  // A code is a sign-in: the owner must have proved they are present recently.
  const session = c.var.session!;
  if (!isFreshSignIn(session, c.var.deps.now(), FRESH_SIGN_IN_WINDOW_MS)) {
    return form ? c.redirect("/admin?err=fresh_sign_in_required", 303) : apiError(c, 403, "fresh_sign_in_required");
  }
  const issued = await issueEnrollmentCode(c.env.DB, accountId, userId, c.var.deps.now());
  if (!issued) return refused(c, form, 404, "not_found");
  c.header("Cache-Control", "no-store");
  c.header("Referrer-Policy", "no-referrer");
  if (form) {
    const seat = await testSeatOfAccount(c.env.DB, accountId);
    return renderPage(
      c,
      TestSeatCodePage({ ...pageProps(c), label: seat?.label ?? "", code: issued.code, expiresAtMs: issued.expiresAtMs }),
    );
  }
  return c.json({ account_id: accountId, enrollment_code: issued.code, expires_at_ms: issued.expiresAtMs });
});

testSeatAdminRoutes.post("/:accountId/revoke", async (c) => {
  const gate = await requireAdmin(c);
  if (gate instanceof Response) return gate;
  const { form, userId } = gate;
  const accountId = c.req.param("accountId");
  if (!isValidId(accountId)) return refused(c, form, 400, "invalid_test_seat");
  const res = await revokeTestSeat(c, accountId, userId);
  if (!res) return refused(c, form, 404, "not_found");
  if (form) return c.redirect(res.brainNotified ? "/admin?ok=test_seat_revoked" : "/admin?err=test_seat_revoked_brain_pending", 303);
  return c.json({ revoked: true, devices_revoked: res.devicesRevoked, brain_notified: res.brainNotified });
});

// --- enrolment (bench machine) -----------------------------------------------

export const testSeatDeviceRoutes = new Hono<AppEnv>();

testSeatDeviceRoutes.post("/enroll", async (c) => {
  c.header("Cache-Control", "no-store");
  const body = await readFields(c);
  if (
    !body ||
    !isEnrollmentCode(body.enrollment_code) ||
    !isValidId(body.device_id) ||
    !isKeyThumbprint(body.key_thumbprint) ||
    (body.label !== undefined && body.label !== null && typeof body.label !== "string")
  ) {
    return apiError(c, 400, "invalid_request");
  }
  const code = body.enrollment_code;
  const deviceId = body.device_id;
  const keyThumbprint = body.key_thumbprint;
  const now = c.var.deps.now();

  // Optional per-client limit (a Workers rate-limiting binding), before any work.
  const limiter = c.env.TEST_SEAT_ENROLL_LIMITER;
  if (limiter) {
    const key = c.req.header("cf-connecting-ip") ?? "unknown";
    if (!(await limiter.limit({ key })).success) {
      c.header("Retry-After", "60");
      return apiError(c, 429, "slow_down");
    }
  }

  // Possession of the key being bound, over this very code. Only checked
  // here: nothing is written until the code matches a live one.
  const proof = await checkKeyProof(c, { keyThumbprint, deviceId, boundSecret: code });
  if (!proof.ok) return apiError(c, 401, proof.error);

  // Unknown, expired, used and revoked codes all look the same.
  const codeHash = await sha256B64url(code);
  const found = await c.env.DB.prepare(
    `SELECT e.account_id FROM test_seat_enrollment_codes e
       JOIN test_seats t ON t.account_id = e.account_id
      WHERE e.code_hash = ? AND e.used_at IS NULL AND e.expires_at > ? AND t.revoked_at IS NULL`,
  )
    .bind(codeHash, now)
    .first<{ account_id: string }>();
  if (!found) return apiError(c, 400, "invalid_grant");
  // The proof is single use (the code stays unused if it was replayed).
  if (!(await recordKeyProof(c, proof.jtiKey))) return apiError(c, 401, "proof_replayed");
  const seat = (await testSeatOfAccount(c.env.DB, found.account_id)) as TestSeatRow;

  // Same tombstone rules as the device flow: a revoked device id never comes
  // back, and an active one keeps its key. The code stays unused.
  const existing = await c.env.DB.prepare("SELECT * FROM desktop_devices WHERE account_id = ? AND device_id = ?")
    .bind(seat.account_id, deviceId)
    .first<DesktopDeviceRow>();
  if (existing && (existing.revoked_at !== null || !ctEqual(existing.key_thumbprint, keyThumbprint))) {
    const reason = existing.revoked_at !== null ? "device_revoked" : "device_key_conflict";
    await recordTestSeatEvent(c.env.DB, { accountId: seat.account_id, kind: "enroll_refused", now, deviceId, detail: reason });
    return c.json({ error: "denied", reason }, 409);
  }

  try {
    await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON);
  } catch (e) {
    return signingUnavailable(c, e);
  }

  // Single use: only one request can win.
  const used = await c.env.DB.prepare(
    "UPDATE test_seat_enrollment_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING account_id",
  )
    .bind(now, codeHash, now)
    .first<{ account_id: string }>();
  if (!used) return apiError(c, 400, "invalid_grant");

  await revokeOtherDevices(c, seat, deviceId);
  const familyId = randomId("fam");
  const refreshToken = newRefreshToken(familyId);
  const refreshHash = await sha256B64url(refreshToken);
  const label = sanitizeLabel(body.label) ?? seat.label;
  // Written only while the seat is live, so a revocation racing this request
  // never leaves an active device behind (revocation revokes the rows it sees;
  // this refuses to write once it has run).
  const live = "EXISTS (SELECT 1 FROM test_seats WHERE account_id = ? AND revoked_at IS NULL)";
  const wrote = existing
    ? await c.env.DB.prepare(
        `UPDATE desktop_devices SET label = ?, refresh_family_id = ?, refresh_token_hash = ?, refresh_expires_at = ?, last_seen_at = ?
          WHERE id = ? AND revoked_at IS NULL AND ${live}`,
      )
        .bind(label, familyId, refreshHash, now + REFRESH_TTL_MS, now, existing.id, seat.account_id)
        .run()
    : await c.env.DB.prepare(
        `INSERT INTO desktop_devices
           (id, user_id, account_id, device_id, key_thumbprint, label, refresh_family_id, refresh_token_hash,
            refresh_expires_at, revoked_at, last_seen_at, created_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ? WHERE ${live}`,
      )
        .bind(randomId("dev"), seat.user_id, seat.account_id, deviceId, keyThumbprint, label, familyId, refreshHash, now + REFRESH_TTL_MS, now, now, seat.account_id)
        .run();
  if ((wrote.meta.changes ?? 0) === 0) return apiError(c, 400, "invalid_grant");

  let minted;
  try {
    minted = await mint(c, { userId: seat.user_id, accountId: seat.account_id, keyThumbprint });
  } catch (e) {
    if (e instanceof TestSeatRevokedError) {
      // Revoked between the write and the mint: leave nothing active.
      await c.env.DB.prepare(
        "UPDATE desktop_devices SET revoked_at = COALESCE(revoked_at, ?), refresh_token_hash = NULL WHERE account_id = ? AND device_id = ?",
      )
        .bind(now, seat.account_id, deviceId)
        .run();
      return apiError(c, 400, "invalid_grant");
    }
    throw e;
  }
  await recordTestSeatEvent(c.env.DB, { accountId: seat.account_id, kind: "enrolled", now, deviceId });
  return c.json({
    status: "approved",
    ...minted,
    refresh_token: refreshToken,
    brain_url: c.env.TAMMA_BRAIN_URL ?? "",
    test_seat: true,
  });
});
