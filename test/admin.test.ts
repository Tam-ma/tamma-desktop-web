import { describe, expect, it } from "vitest";
import type { BrainAnalyticsSnapshot, BrainCellInfo, BrainPackInfo } from "../src/lib/brain";
import { createHarness, deviceKeyThumbprint, json, T0 } from "./helpers/harness";

const SAMPLE_ANALYTICS: BrainAnalyticsSnapshot = {
  generated_at_ms: T0,
  uptime_seconds: 90_060,
  backend: "elsa_cells",
  audit_healthy: true,
  totals: {
    requests_total: 420,
    status_2xx: 405,
    status_4xx: 12,
    status_5xx: 3,
    runs_started: 88,
    children_spawned: 24,
    idempotent_replays: 5,
    auth_failures: 7,
    entitlement_denied: 4,
    rate_limited: 1,
    anomaly_blocked: 0,
    devices_revoked: 2,
    cell_failures: 1,
    audit_written: 190,
    audit_dropped: 0,
  },
  routes: [
    {
      route: "/v1/workflows/start",
      total: 88,
      status_2xx: 86,
      status_4xx: 2,
      status_5xx: 0,
      avg_ms: 2.34,
      p50_ms: 1.8,
      p95_ms: 4.5,
      p99_ms: 8.2,
    },
    {
      route: "/v1/workflows/next-step",
      total: 310,
      status_2xx: 300,
      status_4xx: 7,
      status_5xx: 3,
      avg_ms: 3.12,
      p50_ms: 2.1,
      p95_ms: 6.4,
      p99_ms: 11.5,
    },
  ],
  packs: {
    total: 2,
    active: 1,
    canary: 1,
    draining: 0,
    retired: 0,
    active_version: "reference@1.0.0",
  },
  cells: {
    total: 2,
    active: 1,
    draining: 1,
    offline: 0,
    desktop_total: 1,
    desktop_active: 1,
    saas_total: 1,
    saas_active: 0,
  },
};

const SAMPLE_CELLS: BrainCellInfo[] = [
  {
    cell_id: "cell-desktop-eu-1",
    pool: "desktop",
    base_url: "http://cell-desktop-1:5000",
    region: "eu-central",
    status: "active",
    weight: 100,
    max_tenants: 0,
  },
  {
    cell_id: "cell-saas-eu-1",
    pool: "saas",
    base_url: "http://cell-saas-1:5000",
    region: "eu-central",
    status: "draining",
    weight: 100,
    max_tenants: 500,
  },
];

const SAMPLE_PACKS: BrainPackInfo[] = [
  {
    pack_id: "reference",
    pack_version: "reference@1.0.0",
    state: "active",
    canary_tenants: [],
    published_at_ms: T0 - 86_400_000,
    workflows: [{ workflow_id: "issue-to-pr", workflow_version: "1.0.0", child_only: false }],
  },
  {
    pack_id: "reference",
    pack_version: "reference@2.0.0",
    state: "canary",
    canary_tenants: ["tenant-canary"],
    published_at_ms: T0 - 3_600_000,
    workflows: [{ workflow_id: "issue-to-pr", workflow_version: "2.0.0", child_only: false }],
  },
];

function mockBrainAdmin(h: Awaited<ReturnType<typeof createHarness>>) {
  h.mock.on("https://brain.test/v1/admin/analytics", (_url, init) => {
    const auth = new Headers(init?.headers).get("authorization");
    if (auth !== "Bearer brain-admin-test") return json({ error: "unauthorized" }, 401);
    return json(SAMPLE_ANALYTICS);
  });
  h.mock.on("https://brain.test/v1/admin/cells/register", () => json({ cells: SAMPLE_CELLS }, 201));
  h.mock.on("https://brain.test/v1/admin/cells/drain", () => json({ cells: SAMPLE_CELLS }));
  h.mock.on("https://brain.test/v1/admin/cells/offline", () => json({ cells: SAMPLE_CELLS }));
  h.mock.on("https://brain.test/v1/admin/cells", () => json({ cells: SAMPLE_CELLS }));
  h.mock.on("https://brain.test/v1/admin/packs/activate", () => json({ packs: SAMPLE_PACKS }));
  h.mock.on("https://brain.test/v1/admin/packs/retire", () => json({ packs: SAMPLE_PACKS }));
  h.mock.on("https://brain.test/v1/admin/packs", () => json({ packs: SAMPLE_PACKS }));
  h.mock.on("https://brain.test/v1/devices/revoke", () => json({ revoked: true }));
}

describe("Brainalytics admin console", () => {
  it("fails closed when ADMIN_EMAILS is unset or empty", async () => {
    const h = await createHarness({ ADMIN_EMAILS: undefined });
    const { jar } = await h.login("owner@example.com");

    const page = await h.request("/admin", { jar });
    expect(page.status).toBe(403);
    expect(await page.text()).toContain("do not have permission");

    const api = await h.request("/api/v1/admin/analytics", { jar });
    expect(api.status).toBe(403);
    expect(await api.json()).toEqual({ error: "forbidden" });

    // Admin link must never appear in nav for non-admins.
    const acct = await (await h.request("/account", { jar })).text();
    expect(acct).not.toContain('href="/admin"');
  });

  it("redirects anonymous users on /admin and returns 401 on /api/v1/admin/analytics", async () => {
    const h = await createHarness({ ADMIN_EMAILS: "admin@example.com" });
    const page = await h.request("/admin");
    expect(page.status).toBe(302);
    expect(page.headers.get("location")).toBe("/login?next=%2Fadmin");

    const api = await h.request("/api/v1/admin/analytics");
    expect(api.status).toBe(401);
    expect(await api.json()).toEqual({ error: "unauthenticated" });
  });

  it("blocks signed-in non-admin users with 403", async () => {
    const h = await createHarness({ ADMIN_EMAILS: "admin@example.com" });
    const { jar, csrf } = await h.login("regular@example.com");

    expect((await h.request("/admin", { jar })).status).toBe(403);
    expect((await h.request("/api/v1/admin/analytics", { jar })).status).toBe(403);
    expect((await h.postJson("/api/v1/admin/cells/drain", { cell_id: "cell-1" }, { jar, csrf })).status).toBe(403);
  });

  it("renders full D1 + Brain analytics, cells, packs, and Arabic RTL for allowlisted admins", async () => {
    const h = await createHarness({ ADMIN_EMAILS: " Ops@Example.com , admin@example.com " });
    mockBrainAdmin(h);

    const { jar, accountId } = await h.login("ops@example.com");
    const user2 = await h.login("pro-user@example.com");
    h.db.raw.prepare("UPDATE accounts SET seat_tier = 'pro', tamma_ai_enabled = 1 WHERE id = ?").run(user2.accountId);

    const jkt = await deviceKeyThumbprint();
    h.db.raw
      .prepare(
        `INSERT INTO desktop_devices
           (id, user_id, account_id, device_id, key_thumbprint, label, refresh_family_id, created_at)
         VALUES ('row-1', ?, ?, 'macbook-pro-1', ?, 'Work Mac', 'fam-1', ?)`,
      )
      .run(user2.userId, user2.accountId, jkt, T0);

    // Nav shows Admin link only to allowlisted admins.
    const accountHtml = await (await h.request("/account", { jar })).text();
    expect(accountHtml).toContain('href="/admin"');

    // Main /admin dashboard renders D1 + Brain telemetry.
    const res = await h.request("/admin", { jar });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const html = await res.text();
    expect(html).toContain("Brainalytics Admin");
    expect(html).toContain("Paid Tamma AI");
    expect(html).toContain("Tamma AI Lite");
    expect(html).toContain("Enabled");
    expect(html).toContain("elsa_cells");
    expect(html).toContain("1d 1h");
    expect(html).toContain("/v1/workflows/start");
    expect(html).toContain("cell-desktop-eu-1");
    expect(html).toContain("cell-saas-eu-1");
    expect(html).toContain("reference@1.0.0");
    expect(html).toContain("reference@2.0.0");
    expect(html).toContain("pro-user@example.com");
    expect(html).toContain("macbook-pro-1");

    // Arabic RTL support works cleanly.
    const ar = await h.request("/admin?lang=ar", { jar });
    expect(ar.status).toBe(200);
    const arHtml = await ar.text();
    expect(arHtml).toContain('lang="ar" dir="rtl"');
    expect(arHtml).toContain("لوحة إدارة Brainalytics");
    expect(arHtml).toContain("Tamma AI المدفوع");
    expect(arHtml).toContain("Tamma AI Lite");

    // JSON analytics endpoint returns structured D1 + Brain data.
    const api = await h.request("/api/v1/admin/analytics", { jar });
    expect(api.status).toBe(200);
    const payload = (await api.json()) as {
      d1: { totalAccounts: number; tammaAiEnabled: number; activeDevices: number };
      brain: { configured: boolean; analytics: BrainAnalyticsSnapshot; cells: BrainCellInfo[]; packs: BrainPackInfo[] };
    };
    expect(payload.d1.totalAccounts).toBe(2);
    expect(payload.d1.tammaAiEnabled).toBe(1);
    expect(payload.d1.activeDevices).toBe(1);
    expect(payload.brain.configured).toBe(true);
    expect(payload.brain.analytics.totals.runs_started).toBe(88);
    expect(payload.brain.cells).toHaveLength(2);
    expect(payload.brain.packs).toHaveLength(2);
    expect(accountId).toBeTruthy();

    // When BETA_PROGRAM=on, free rows in the /admin accounts table show beta access instead of Lite.
    const betaH = await createHarness({ ADMIN_EMAILS: "admin@example.com", BETA_PROGRAM: "on" });
    mockBrainAdmin(betaH);
    const betaAdmin = await betaH.login("admin@example.com");
    const betaHtml = await (await betaH.request("/admin", { jar: betaAdmin.jar })).text();
    expect(betaHtml).toContain("Included free during the beta");
  });

  it("enforces CSRF and executes cell, pack, and device revoke actions", async () => {
    const h = await createHarness({ ADMIN_EMAILS: "admin@example.com" });
    mockBrainAdmin(h);
    const { jar, csrf } = await h.login("admin@example.com");
    const target = await h.login("victim@example.com");
    const jkt = await deviceKeyThumbprint();
    h.db.raw
      .prepare(
        `INSERT INTO desktop_devices
           (id, user_id, account_id, device_id, key_thumbprint, label, refresh_family_id, created_at)
         VALUES ('row-2', ?, ?, 'lost-laptop', ?, 'Lost Laptop', 'fam-2', ?)`,
      )
      .run(target.userId, target.accountId, jkt, T0);

    // Missing CSRF -> 403 on every admin mutation.
    expect((await h.postForm("/api/v1/admin/cells/drain", { cell_id: "cell-desktop-eu-1" }, { jar })).status).toBe(403);
    expect((await h.postForm("/api/v1/admin/packs/activate", { pack_version: "reference@2.0.0" }, { jar })).status).toBe(403);
    expect((await h.postForm("/api/v1/admin/devices/lost-laptop/revoke", { account_id: target.accountId }, { jar })).status).toBe(403);

    // Register cell.
    const reg = await h.postForm(
      "/api/v1/admin/cells/register",
      {
        csrf_token: csrf,
        cell_id: "cell-desktop-eu-2",
        pool: "desktop",
        base_url: "http://cell-desktop-2:5000",
        region: "eu-central",
        weight: "100",
        max_tenants: "0",
      },
      { jar },
    );
    expect(reg.status).toBe(303);
    expect(reg.headers.get("location")).toBe("/admin?ok=cell_registered");

    // Drain + offline cell.
    const drain = await h.postForm("/api/v1/admin/cells/drain", { csrf_token: csrf, cell_id: "cell-desktop-eu-1" }, { jar });
    expect(drain.status).toBe(303);
    expect(drain.headers.get("location")).toBe("/admin?ok=cell_draining");

    const offline = await h.postForm("/api/v1/admin/cells/offline", { csrf_token: csrf, cell_id: "cell-saas-eu-1" }, { jar });
    expect(offline.status).toBe(303);
    expect(offline.headers.get("location")).toBe("/admin?ok=cell_offline");

    // Activate + retire pack.
    const act = await h.postForm("/api/v1/admin/packs/activate", { csrf_token: csrf, pack_version: "reference@2.0.0" }, { jar });
    expect(act.status).toBe(303);
    expect(act.headers.get("location")).toBe("/admin?ok=pack_activated");

    const ret = await h.postForm("/api/v1/admin/packs/retire", { csrf_token: csrf, pack_version: "reference@1.0.0" }, { jar });
    expect(ret.status).toBe(303);
    expect(ret.headers.get("location")).toBe("/admin?ok=pack_retired");

    // Admin device revoke updates D1 AND notifies Brain.
    const rev = await h.postForm(
      "/api/v1/admin/devices/lost-laptop/revoke",
      { csrf_token: csrf, account_id: target.accountId },
      { jar },
    );
    expect(rev.status).toBe(303);
    expect(rev.headers.get("location")).toBe("/admin?ok=device_revoked");

    const devRow = h.db.get<{ revoked_at: number | null }>(
      "SELECT revoked_at FROM desktop_devices WHERE device_id = 'lost-laptop'",
    );
    expect(devRow?.revoked_at).toBe(T0);
    expect(h.mock.calls.some((c) => c.url === "https://brain.test/v1/devices/revoke")).toBe(true);
  });

  it("degrades gracefully when Brain is unconfigured or unreachable", async () => {
    const unconf = await createHarness({
      ADMIN_EMAILS: "admin@example.com",
      TAMMA_BRAIN_URL: undefined,
      TAMMA_BRAIN_ADMIN_TOKEN: undefined,
    });
    const uLogin = await unconf.login("admin@example.com");
    const uHtml = await (await unconf.request("/admin", { jar: uLogin.jar })).text();
    expect(uHtml).toContain("not configured");
    expect(uHtml).toContain("admin@example.com");

    const down = await createHarness({ ADMIN_EMAILS: "admin@example.com" });
    down.mock.on("https://brain.test/", () => {
      throw new Error("connection refused");
    });
    const dLogin = await down.login("admin@example.com");
    const dRes = await down.request("/admin", { jar: dLogin.jar });
    expect(dRes.status).toBe(200);
    expect(await dRes.text()).toContain("could not be reached");
  });
});
