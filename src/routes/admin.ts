import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { isSeatTier, type SeatTier } from "../env";
import { isAdminSession } from "../lib/admin";
import { buildAccountExport, deleteAccount, findSubjectByEmail } from "../lib/erasure";
import {
  brainActivatePack,
  brainDrainCell,
  brainOfflineCell,
  brainRegisterCell,
  brainRetirePack,
  fetchBrainAnalytics,
  fetchBrainCells,
  fetchBrainPacks,
  isBrainConfigured,
  notifyBrainRevoke,
  type BrainAnalyticsSnapshot,
  type BrainCellInfo,
  type BrainCellPool,
  type BrainErrorReason,
  type BrainPackInfo,
  type BrainResult,
} from "../lib/brain";
import { apiError, isFormRequest, readFields, str } from "../lib/http";
import { csrfOk } from "../lib/session";
import { isValidId, sanitizeLabel } from "../lib/validate";
import { AdminPage, ErrorPage, type AdminAccountRow, type AdminDeviceRow, type D1AdminSummary } from "../views/pages";
import { pageProps, renderPage } from "../views/render";
import { listTestSeats } from "./test-seats";

function isValidPackVersion(v: unknown): v is string {
  if (typeof v !== "string" || v.length < 3 || v.length > 257) return false;
  const at = v.indexOf("@");
  if (at <= 0 || at !== v.lastIndexOf("@") || at === v.length - 1) return false;
  return isValidId(v.slice(0, at)) && isValidId(v.slice(at + 1));
}

function isValidHttpUrl(v: unknown): v is string {
  if (typeof v !== "string" || v.length === 0 || v.length > 256) return false;
  try {
    const u = new URL(v);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function parseBoundedInt(v: unknown, fallback: number, min: number, max: number): number | null {
  if (v === undefined || v === null || v === "") return fallback;
  const n = typeof v === "number" ? v : Number(String(v).trim());
  if (!Number.isInteger(n) || n < min || n > max) return null;
  return n;
}

const NOT_TEST_ACCOUNT = "id NOT IN (SELECT account_id FROM test_seats)";

export async function loadD1Summary(c: Ctx): Promise<{
  summary: D1AdminSummary;
  accounts: AdminAccountRow[];
  devices: AdminDeviceRow[];
}> {
  const [tierRows, aiRow, devRow, accountRows, deviceRows] = await Promise.all([
    // Test seats are not customers: they are left out of every count and
    // list here and shown in their own section instead.
    c.env.DB.prepare(`SELECT seat_tier, COUNT(*) AS cnt FROM accounts WHERE ${NOT_TEST_ACCOUNT} GROUP BY seat_tier`).all<{
      seat_tier: string;
      cnt: number;
    }>(),
    c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM accounts WHERE tamma_ai_enabled = 1 AND seat_tier != 'free' AND ${NOT_TEST_ACCOUNT}`,
    ).first<{ cnt: number }>(),
    c.env.DB.prepare(
      `SELECT
         SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END) AS active_cnt,
         SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END) AS revoked_cnt
       FROM desktop_devices
      WHERE account_id NOT IN (SELECT account_id FROM test_seats)`,
    ).first<{ active_cnt: number | null; revoked_cnt: number | null }>(),
    c.env.DB.prepare(
      `SELECT a.id AS account_id, u.email, a.seat_tier, a.tamma_ai_enabled, a.subscription_status, a.created_at
         FROM accounts a
         JOIN users u ON u.id = a.owner_user_id
        WHERE a.id NOT IN (SELECT account_id FROM test_seats)
        ORDER BY a.created_at DESC
        LIMIT 20`,
    ).all<{
      account_id: string;
      email: string;
      seat_tier: string;
      tamma_ai_enabled: number;
      subscription_status: string | null;
      created_at: number;
    }>(),
    c.env.DB.prepare(
      `SELECT d.device_id, d.account_id, d.user_id, u.email, d.label, d.last_seen_at, d.created_at
         FROM desktop_devices d
         JOIN users u ON u.id = d.user_id
        WHERE d.revoked_at IS NULL AND d.account_id NOT IN (SELECT account_id FROM test_seats)
        ORDER BY COALESCE(d.last_seen_at, d.created_at) DESC
        LIMIT 25`,
    ).all<AdminDeviceRow>(),
  ]);

  const byTier: Record<SeatTier, number> = { free: 0, pro: 0, team: 0, enterprise: 0 };
  let totalAccounts = 0;
  for (const r of tierRows.results) {
    const cnt = Number(r.cnt ?? 0);
    totalAccounts += cnt;
    if (isSeatTier(r.seat_tier)) byTier[r.seat_tier] = cnt;
  }

  const summary: D1AdminSummary = {
    totalAccounts,
    byTier,
    tammaAiEnabled: Number(aiRow?.cnt ?? 0),
    activeDevices: Number(devRow?.active_cnt ?? 0),
    revokedDevices: Number(devRow?.revoked_cnt ?? 0),
  };

  const accounts: AdminAccountRow[] = accountRows.results.map((r) => ({
    account_id: r.account_id,
    email: r.email,
    seat_tier: isSeatTier(r.seat_tier) ? r.seat_tier : "free",
    // Stored paid Tamma AI entitlement; free accounts still receive Tamma AI Lite.
    tamma_ai_enabled: r.tamma_ai_enabled === 1 && r.seat_tier !== "free",
    subscription_status: r.subscription_status,
    created_at: r.created_at,
  }));

  return { summary, accounts, devices: deviceRows.results };
}

interface BrainBundle {
  configured: boolean;
  error: BrainErrorReason | null;
  analytics: BrainAnalyticsSnapshot | null;
  cells: BrainCellInfo[];
  packs: BrainPackInfo[];
}

async function loadBrainBundle(c: Ctx): Promise<BrainBundle> {
  if (!isBrainConfigured(c.env)) {
    return { configured: false, error: "unconfigured", analytics: null, cells: [], packs: [] };
  }
  const [analyticsRes, cellsRes, packsRes] = await Promise.all([
    fetchBrainAnalytics(c.env, c.var.deps.fetch),
    fetchBrainCells(c.env, c.var.deps.fetch),
    fetchBrainPacks(c.env, c.var.deps.fetch),
  ]);

  const firstErr = !analyticsRes.ok
    ? analyticsRes.reason
    : !cellsRes.ok
      ? cellsRes.reason
      : !packsRes.ok
        ? packsRes.reason
        : null;

  return {
    configured: true,
    error: analyticsRes.ok ? null : firstErr,
    analytics: analyticsRes.ok ? (analyticsRes.data ?? null) : null,
    cells: cellsRes.ok ? (cellsRes.data?.cells ?? []) : [],
    packs: packsRes.ok ? (packsRes.data?.packs ?? []) : [],
  };
}

function respondBrainMutation<T>(c: Ctx, form: boolean, okCode: string, res: BrainResult<T>) {
  if (res.ok) {
    return form ? c.redirect(`/admin?ok=${okCode}`, 303) : c.json(res.data, 200);
  }
  if (form) return c.redirect(`/admin?err=${res.reason}`, 303);
  if (res.reason === "unconfigured" || res.reason === "misconfigured") return apiError(c, 503, "brain_unconfigured");
  if (res.reason === "unauthorized") return apiError(c, 502, "brain_unauthorized");
  if (res.reason === "unreachable") return apiError(c, 502, "brain_unreachable");
  return apiError(c, 502, "brain_error");
}

// --- SSR Admin Page ----------------------------------------------------------

export const adminPageRoutes = new Hono<AppEnv>();

adminPageRoutes.get("/admin", async (c) => {
  const session = c.var.session;
  if (!session) return c.redirect("/login?next=%2Fadmin", 302);
  if (!isAdminSession(c.env, session)) {
    return renderPage(c, ErrorPage({ ...pageProps(c), message: "error.forbidden" }), 403);
  }
  const [{ summary, accounts, devices }, brain, testSeats] = await Promise.all([loadD1Summary(c), loadBrainBundle(c), listTestSeats(c)]);
  const okNotice = c.req.query("ok") ?? null;
  const errNotice = c.req.query("err") ?? null;
  return renderPage(
    c,
    AdminPage({
      ...pageProps(c),
      d1: summary,
      accounts,
      devices,
      testSeats,
      brainConfigured: brain.configured,
      brainError: brain.error,
      analytics: brain.analytics,
      cells: brain.cells,
      packs: brain.packs,
      okNotice,
      errNotice,
    }),
  );
});

// --- Admin JSON & Action API (/api/v1/admin/*) -------------------------------

export const adminApiRoutes = new Hono<AppEnv>();

adminApiRoutes.get("/analytics", async (c) => {
  c.header("Cache-Control", "no-store");
  const session = c.var.session;
  if (!session) return apiError(c, 401, "unauthenticated");
  if (!isAdminSession(c.env, session)) return apiError(c, 403, "forbidden");
  const [{ summary }, brain] = await Promise.all([loadD1Summary(c), loadBrainBundle(c)]);
  return c.json({
    generated_at_ms: c.var.deps.now(),
    d1: summary,
    brain: {
      configured: brain.configured,
      error: brain.error,
      analytics: brain.analytics,
      cells: brain.cells,
      packs: brain.packs,
    },
  });
});

async function requireAdminPost(c: Ctx): Promise<{ form: boolean; body: Record<string, unknown> } | Response> {
  const form = isFormRequest(c);
  const session = c.var.session;
  if (!session) return form ? c.redirect("/login?next=%2Fadmin", 303) : apiError(c, 401, "unauthenticated");
  if (!isAdminSession(c.env, session)) return apiError(c, 403, "forbidden");
  const body = await readFields(c);
  if (!body) return form ? c.redirect("/admin?err=invalid_request", 303) : apiError(c, 400, "invalid_request");
  if (!csrfOk(c, session, body)) return apiError(c, 403, "csrf");
  return { form, body };
}

adminApiRoutes.post("/cells/register", async (c) => {
  const gate = await requireAdminPost(c);
  if (gate instanceof Response) return gate;
  const { form, body } = gate;
  const cellId = str(body.cell_id)?.trim();
  const poolRaw = str(body.pool)?.trim();
  const baseUrl = str(body.base_url)?.trim();
  const region = sanitizeLabel(body.region) ?? "";
  const weight = parseBoundedInt(body.weight, 100, 1, 10_000);
  const maxTenants = parseBoundedInt(body.max_tenants, 0, 0, 1_000_000);

  const pool: BrainCellPool | null = poolRaw === "desktop" || poolRaw === "saas" ? poolRaw : null;
  if (!isValidId(cellId) || !pool || !isValidHttpUrl(baseUrl) || weight === null || maxTenants === null) {
    return form ? c.redirect("/admin?err=invalid_cell", 303) : apiError(c, 400, "invalid_cell");
  }
  const res = await brainRegisterCell(c.env, c.var.deps.fetch, {
    cell_id: cellId,
    pool,
    base_url: baseUrl,
    region,
    weight,
    max_tenants: maxTenants,
  });
  return respondBrainMutation(c, form, "cell_registered", res);
});

adminApiRoutes.post("/cells/drain", async (c) => {
  const gate = await requireAdminPost(c);
  if (gate instanceof Response) return gate;
  const { form, body } = gate;
  const cellId = str(body.cell_id)?.trim();
  if (!isValidId(cellId)) return form ? c.redirect("/admin?err=invalid_cell_id", 303) : apiError(c, 400, "invalid_cell_id");
  const res = await brainDrainCell(c.env, c.var.deps.fetch, cellId);
  return respondBrainMutation(c, form, "cell_draining", res);
});

adminApiRoutes.post("/cells/offline", async (c) => {
  const gate = await requireAdminPost(c);
  if (gate instanceof Response) return gate;
  const { form, body } = gate;
  const cellId = str(body.cell_id)?.trim();
  if (!isValidId(cellId)) return form ? c.redirect("/admin?err=invalid_cell_id", 303) : apiError(c, 400, "invalid_cell_id");
  const res = await brainOfflineCell(c.env, c.var.deps.fetch, cellId);
  return respondBrainMutation(c, form, "cell_offline", res);
});

adminApiRoutes.post("/packs/activate", async (c) => {
  const gate = await requireAdminPost(c);
  if (gate instanceof Response) return gate;
  const { form, body } = gate;
  const packVersion = str(body.pack_version)?.trim();
  if (!isValidPackVersion(packVersion)) {
    return form ? c.redirect("/admin?err=invalid_pack_version", 303) : apiError(c, 400, "invalid_pack_version");
  }
  const res = await brainActivatePack(c.env, c.var.deps.fetch, packVersion);
  return respondBrainMutation(c, form, "pack_activated", res);
});

adminApiRoutes.post("/packs/retire", async (c) => {
  const gate = await requireAdminPost(c);
  if (gate instanceof Response) return gate;
  const { form, body } = gate;
  const packVersion = str(body.pack_version)?.trim();
  if (!isValidPackVersion(packVersion)) {
    return form ? c.redirect("/admin?err=invalid_pack_version", 303) : apiError(c, 400, "invalid_pack_version");
  }
  const res = await brainRetirePack(c.env, c.var.deps.fetch, packVersion);
  return respondBrainMutation(c, form, "pack_retired", res);
});

adminApiRoutes.post("/devices/:deviceId/revoke", async (c) => {
  const gate = await requireAdminPost(c);
  if (gate instanceof Response) return gate;
  const { form, body } = gate;
  const deviceId = c.req.param("deviceId");
  const accountId = str(body.account_id)?.trim();
  if (!isValidId(deviceId) || !isValidId(accountId)) {
    return form ? c.redirect("/admin?err=invalid_device", 303) : apiError(c, 400, "invalid_device");
  }
  const now = c.var.deps.now();
  const row = await c.env.DB.prepare(
    `UPDATE desktop_devices
        SET revoked_at = COALESCE(revoked_at, ?), refresh_token_hash = NULL
      WHERE account_id = ? AND device_id = ?
      RETURNING user_id, account_id, device_id`,
  )
    .bind(now, accountId, deviceId)
    .first<{ user_id: string; account_id: string; device_id: string }>();

  if (!row) return form ? c.redirect("/admin?err=not_found", 303) : apiError(c, 404, "not_found");
  const brainNotified = await notifyBrainRevoke(c.env, c.var.deps.fetch, {
    tenantId: row.account_id,
    seatId: row.user_id,
    deviceId: row.device_id,
  });
  return form ? c.redirect("/admin?ok=device_revoked", 303) : c.json({ revoked: true, brain_notified: brainNotified });
});

// --- Operator-handled privacy requests -------------------------------------
// For a request that arrives by email (see the wiki "Privacy" page): after
// verifying the person, an admin exports or deletes their data by email.

adminApiRoutes.post("/privacy/export", async (c) => {
  c.header("Cache-Control", "no-store");
  const r = await requireAdminPost(c);
  if (r instanceof Response) return r;
  const email = typeof r.body["email"] === "string" ? r.body["email"] : "";
  const subject = email ? await findSubjectByEmail(c.env, email) : null;
  if (!subject) return apiError(c, 404, "not_found");
  const data = await buildAccountExport(c, subject);
  c.header("Content-Disposition", 'attachment; filename="tamma-desktop-account.json"');
  return c.json(data, 200);
});

adminApiRoutes.post("/privacy/delete", async (c) => {
  const r = await requireAdminPost(c);
  if (r instanceof Response) return r;
  const email = typeof r.body["email"] === "string" ? r.body["email"].trim().toLowerCase() : "";
  const confirm = typeof r.body["confirm_email"] === "string" ? r.body["confirm_email"].trim().toLowerCase() : "";
  if (!email || email !== confirm) return apiError(c, 400, "confirm_email_mismatch");
  const subject = await findSubjectByEmail(c.env, email);
  if (!subject) return apiError(c, 404, "not_found");
  if (subject.userId === c.var.session?.userId) return apiError(c, 400, "use_account_page");
  await deleteAccount(c, subject);
  return c.json({ deleted: true }, 200);
});
