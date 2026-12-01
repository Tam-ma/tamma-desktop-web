import { beforeEach, describe, expect, it } from "vitest";
import { processErasureJobs } from "../src/lib/erasure";
import { createHarness, json, T0, type Harness } from "./helpers/harness";

const tables = ["users", "accounts", "oauth_identities", "sessions", "desktop_devices", "device_auth_requests"] as const;

describe("account export and deletion", () => {
  let h: Harness;
  let brain: { revoke: unknown[]; erase: unknown[]; eraseStatus: number };
  let stripeDeletes: string[];

  beforeEach(async () => {
    h = await createHarness();
    brain = { revoke: [], erase: [], eraseStatus: 200 };
    stripeDeletes = [];
    h.mock.on("https://brain.test/v1/devices/revoke", (_u, init) => {
      brain.revoke.push(JSON.parse(String(init?.body)));
      return json({ revoked: true });
    });
    h.mock.on("https://brain.test/v1/seats/erase", (_u, init) => {
      brain.erase.push(JSON.parse(String(init?.body)));
      return json({ erased: brain.eraseStatus < 300 }, brain.eraseStatus);
    });
    h.mock.on("https://api.stripe.com/v1/customers/", (u, init) => {
      stripeDeletes.push(`${init?.method} ${u.pathname}`);
      return json({ id: u.pathname.split("/").pop(), deleted: true });
    });
  });

  const seed = (userId: string, accountId: string) => {
    h.db.raw.prepare("UPDATE accounts SET stripe_customer_id = 'cus_123' WHERE id = ?").run(accountId);
    h.db.raw
      .prepare(
        `INSERT INTO desktop_devices (id, user_id, account_id, device_id, key_thumbprint, label, refresh_family_id, refresh_token_hash, created_at)
         VALUES ('dd1', ?, ?, 'desk-1', 'thumb-abc', 'Laptop', 'fam-1', 'SECRET_REFRESH_HASH', ?)`,
      )
      .run(userId, accountId, T0);
  };

  it("exports the person's data as JSON without hashes or tokens", async () => {
    const { jar, userId, accountId } = await h.login("export@example.com");
    seed(userId, accountId);
    const res = await h.request("/api/v1/account/export", { jar });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-disposition")).toContain("attachment");
    expect(res.headers.get("cache-control")).toContain("no-store");
    const text = await res.text();
    const body = JSON.parse(text);
    expect(body.format).toBe("tamma-desktop-account-export");
    expect(body.user.email).toBe("export@example.com");
    expect(body.account.stripe_customer_id).toBe("cus_123");
    expect(body.devices).toHaveLength(1);
    expect(body.devices[0].device_id).toBe("desk-1");
    expect(text).not.toContain("SECRET_REFRESH_HASH");
    expect(text).not.toMatch(/csrf|token_hash|refresh_token/i);
  });

  it("export requires a session", async () => {
    const res = await h.request("/api/v1/account/export");
    expect(res.status).toBe(401);
  });

  it("delete needs CSRF and the matching email", async () => {
    const { jar, csrf } = await h.login("keep@example.com");
    expect((await h.postJson("/api/v1/account/delete", { confirm_email: "keep@example.com" }, { jar })).status).toBe(403);
    const bad = await h.postJson("/api/v1/account/delete", { confirm_email: "other@example.com" }, { jar, csrf });
    expect(bad.status).toBe(400);
    expect(h.db.get("SELECT 1 AS x FROM users WHERE email = 'keep@example.com'")).toBeDefined();
  });

  it("deletes everything in D1, revokes devices, erases the seat and deletes the Stripe customer", async () => {
    const { jar, csrf, userId, accountId } = await h.login("gone@example.com");
    seed(userId, accountId);
    const res = await h.postJson("/api/v1/account/delete", { confirm_email: "Gone@Example.com" }, { jar, csrf });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ deleted: true });

    for (const t of tables) {
      const n = h.db.get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${t}`)!.n;
      expect(n, t).toBe(0);
    }
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM magic_links")!.n).toBe(0);
    expect(brain.revoke).toEqual([expect.objectContaining({ tenant_id: accountId, seat_id: userId, device_id: "desk-1" })]);
    expect(brain.erase).toEqual([{ tenant_id: accountId, seat_id: userId }]);
    expect(stripeDeletes).toEqual(["DELETE /v1/customers/cus_123"]);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);

    // The session is gone too.
    expect((await h.request("/api/v1/account/export", { jar })).status).toBe(401);
  });

  it("the form post redirects home with a notice; a mismatch redirects back to the account page", async () => {
    const { jar, csrf } = await h.login("form@example.com");
    const bad = await h.request("/api/v1/account/delete", {
      method: "POST",
      jar,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: csrf, confirm_email: "x@example.com" }).toString(),
    });
    expect(bad.status).toBe(303);
    expect(bad.headers.get("location")).toBe("/account?err=delete_confirm");
    const ok = await h.request("/api/v1/account/delete", {
      method: "POST",
      jar,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: csrf, confirm_email: "form@example.com" }).toString(),
    });
    expect(ok.status).toBe(303);
    expect(ok.headers.get("location")).toBe("/?deleted=1");
  });

  it("keeps an opaque job when tamma-brain fails, and the cron finishes it", async () => {
    const { jar, csrf, userId, accountId } = await h.login("retry@example.com");
    seed(userId, accountId);
    brain.eraseStatus = 503;
    await h.postJson("/api/v1/account/delete", { confirm_email: "retry@example.com" }, { jar, csrf });
    const job = h.db.get<Record<string, unknown>>("SELECT * FROM erasure_jobs")!;
    expect(job).toMatchObject({ tenant_id: accountId, seat_id: userId, brain_done: 0, stripe_done: 1, attempts: 1, last_error: "brain" });
    expect(JSON.stringify(job)).not.toContain("retry@example.com");
    expect(stripeDeletes).toHaveLength(1);

    brain.eraseStatus = 200;
    await processErasureJobs(h.env, h.mock.fetch, T0 + 3_600_000);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);
    expect(brain.erase).toHaveLength(2);
    expect(stripeDeletes).toHaveLength(1); // not repeated
  });

  it("the account page shows the export link and the delete form", async () => {
    const { jar } = await h.login("page@example.com");
    const html = await (await h.request("/account", { jar })).text();
    expect(html).toContain('href="/api/v1/account/export"');
    expect(html).toContain('action="/api/v1/account/delete"');
    expect(html).toContain('name="confirm_email"');
    expect(html).toContain("https://tamma.dev/privacy");
  });
});
