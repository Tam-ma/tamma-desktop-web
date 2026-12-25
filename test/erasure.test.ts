import { beforeEach, describe, expect, it } from "vitest";
import { MAX_ERASURE_ATTEMPTS, processErasureJobs } from "../src/lib/erasure";
import { brainEraseSeat } from "../src/lib/brain";
import type { Env } from "../src/env";
import { signStripePayload } from "../src/lib/stripe";
import { createHarness, json, T0, type Harness } from "./helpers/harness";

const tables = ["users", "accounts", "login_methods", "sessions", "desktop_devices", "device_auth_requests"] as const;

describe("account export and deletion", () => {
  let h: Harness;
  let brain: { revoke: unknown[]; erase: unknown[]; eraseStatus: number; logged: boolean };
  let stripeDeletes: string[];
  let stripeStatus: number;

  beforeEach(async () => {
    h = await createHarness();
    brain = { revoke: [], erase: [], eraseStatus: 200, logged: true };
    stripeDeletes = [];
    stripeStatus = 200;
    h.mock.on("https://brain.test/v1/devices/revoke", (_u, init) => {
      brain.revoke.push(JSON.parse(String(init?.body)));
      return json({ revoked: true });
    });
    h.mock.on("https://brain.test/v1/seats/erase", (_u, init) => {
      brain.erase.push(JSON.parse(String(init?.body)));
      if (brain.eraseStatus >= 300) return json({ erased: false }, brain.eraseStatus);
      return json(brain.logged ? { erased: true, logged: true } : { erased: true }, brain.eraseStatus);
    });
    h.mock.on("https://api.stripe.com/v1/customers/", (u, init) => {
      stripeDeletes.push(`${init?.method} ${u.pathname}`);
      if (stripeStatus >= 300) return json({ error: { message: "down" } }, stripeStatus);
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

  it("export notes say Tamma AI run data is kept at most 7 days", async () => {
    const { jar } = await h.login("retention@example.com");
    const body = (await (await h.request("/api/v1/account/export", { jar })).json()) as { notes: string[] };
    const aiNote = body.notes.find((n) => n.startsWith("Tamma AI"));
    expect(aiNote).toContain("keeps it for at most 7 days");
    expect(JSON.stringify(body.notes)).not.toMatch(/48 ?h(ours)?|two days|2 days/i);
    expect(aiNote).toContain("A run waiting for your answer can be kept longer, until you answer or cancel it, or until the wait ends.");
  });

  it("export notes are in Arabic for someone who uses the site in Arabic", async () => {
    const { jar } = await h.login("arabic@example.com");
    const body = (await (await h.request("/api/v1/account/export?lang=ar", { jar })).json()) as { notes: string[] };
    expect(body.notes).toHaveLength(3);
    expect(body.notes[1]).toContain("7 أيام");
    expect(body.notes[1]).toContain("ينتظر ردك فقد يبقى محفوظاً لمدة أطول");
    expect(body.notes[2]).toContain("https://tamma.dev/privacy");
  });

  it("export includes the subscription id, approved device sign-in requests and sign-in links", async () => {
    const { jar, userId, accountId } = await h.login("more@example.com");
    seed(userId, accountId);
    h.db.raw.prepare("UPDATE accounts SET stripe_subscription_id = 'sub_9' WHERE id = ?").run(accountId);
    h.db.raw
      .prepare(
        `INSERT INTO device_auth_requests (device_code_hash, user_code, device_id, key_thumbprint, label, status, approved_user_id, approved_account_id, expires_at, created_at)
         VALUES ('SECRET_DEVICE_CODE_HASH', 'ABCD-EFGH', 'desk-2', 'thumb-2', 'Desktop', 'approved', ?, ?, ?, ?)`,
      )
      .run(userId, accountId, T0 + 600_000, T0);
    const text = await (await h.request("/api/v1/account/export", { jar })).text();
    const body = JSON.parse(text);
    expect(body.account.stripe_subscription_id).toBe("sub_9");
    expect(body.device_sign_in_requests).toEqual([expect.objectContaining({ device_id: "desk-2", status: "approved" })]);
    expect(Array.isArray(body.sign_in_links)).toBe(true);
    expect(body.sign_in_links.length).toBeGreaterThan(0);
    expect(text).not.toContain("SECRET_DEVICE_CODE_HASH");
    expect(text).not.toContain("ABCD-EFGH");
    for (const { token_hash } of h.db.raw.prepare("SELECT token_hash FROM magic_links").all() as Array<{ token_hash: string }>) {
      expect(text).not.toContain(token_hash);
    }
  });

  it("deletes a Stripe customer linked by a checkout that lands just before the deletion batch", async () => {
    const { jar, csrf, accountId } = await h.login("race@example.com");
    // The webhook links the customer after deleteAccount's reads but before its batch.
    const realBatch = h.env.DB.batch.bind(h.env.DB);
    h.env.DB.batch = (async (stmts: Parameters<typeof realBatch>[0]) => {
      h.db.raw.prepare("UPDATE accounts SET stripe_customer_id = 'cus_race' WHERE id = ?").run(accountId);
      return realBatch(stmts);
    }) as typeof h.env.DB.batch;
    const res = await h.postJson("/api/v1/account/delete", { confirm_email: "race@example.com" }, { jar, csrf });
    expect(res.status).toBe(200);
    expect(stripeDeletes).toEqual(["DELETE /v1/customers/cus_race"]);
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

  it("keeps the job pending when tamma-brain erased the seat but did not log it", async () => {
    const { jar, csrf, userId, accountId } = await h.login("unlogged@example.com");
    seed(userId, accountId);
    brain.logged = false;
    await h.postJson("/api/v1/account/delete", { confirm_email: "unlogged@example.com" }, { jar, csrf });
    expect(h.db.get<Record<string, unknown>>("SELECT * FROM erasure_jobs")).toMatchObject({ brain_done: 0, stripe_done: 1, last_error: "brain" });

    brain.logged = true;
    await processErasureJobs(h.env, h.mock.fetch, T0 + 3_600_000);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);
    expect(brain.erase).toHaveLength(2);
  });

  it("the account page shows the export link and the delete form", async () => {
    const { jar } = await h.login("page@example.com");
    const html = await (await h.request("/account", { jar })).text();
    expect(html).toContain('href="/api/v1/account/export"');
    expect(html).toContain('action="/api/v1/account/delete"');
    expect(html).toContain('name="confirm_email"');
    expect(html).toContain("https://tamma.dev/privacy");
  });

  const jobs = () => h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n;

  it("retries when tamma-brain does not have the erase endpoint yet (404)", async () => {
    const { jar, csrf } = await h.login("brain404@example.com");
    brain.eraseStatus = 404;
    await h.postJson("/api/v1/account/delete", { confirm_email: "brain404@example.com" }, { jar, csrf });
    expect(h.db.get("SELECT brain_done, last_error FROM erasure_jobs")).toEqual({ brain_done: 0, last_error: "brain" });
    brain.eraseStatus = 200;
    await processErasureJobs(h.env, h.mock.fetch, T0 + 3_600_000);
    expect(jobs()).toBe(0);
  });

  it("retries a failed Stripe delete without repeating the brain step", async () => {
    const { jar, csrf, userId, accountId } = await h.login("stripe5xx@example.com");
    seed(userId, accountId);
    stripeStatus = 500;
    await h.postJson("/api/v1/account/delete", { confirm_email: "stripe5xx@example.com" }, { jar, csrf });
    expect(h.db.get("SELECT brain_done, stripe_done, last_error FROM erasure_jobs")).toEqual({ brain_done: 1, stripe_done: 0, last_error: "stripe_500" });
    stripeStatus = 200;
    await processErasureJobs(h.env, h.mock.fetch, T0 + 3_600_000);
    expect(jobs()).toBe(0);
    expect(brain.erase).toHaveLength(1);
    expect(stripeDeletes).toHaveLength(2);
  });

  it("a stuck job is retried daily and does not starve newer jobs", async () => {
    brain.eraseStatus = 503;
    const insert = h.db.raw.prepare(
      "INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, attempts, created_at, updated_at) VALUES (?, 't', 's', '[]', ?, ?, ?)",
    );
    for (let i = 0; i < 100; i++) insert.run(`old${i}`, MAX_ERASURE_ATTEMPTS, T0 - 1000, T0 - 1000);
    insert.run("fresh", 0, T0, T0);
    await processErasureJobs(h.env, h.mock.fetch, T0 + 3_600_000);
    // Stuck jobs tried within the last day are skipped; the fresh one runs.
    expect(h.db.get<{ attempts: number }>("SELECT attempts FROM erasure_jobs WHERE id = 'fresh'")!.attempts).toBe(1);
    expect(h.db.get<{ attempts: number }>("SELECT attempts FROM erasure_jobs WHERE id = 'old0'")!.attempts).toBe(MAX_ERASURE_ATTEMPTS);
    // A day later they are retried again.
    await processErasureJobs(h.env, h.mock.fetch, T0 + 25 * 3_600_000);
    expect(h.db.get<{ attempts: number }>("SELECT attempts FROM erasure_jobs WHERE id = 'old0'")!.attempts).toBe(MAX_ERASURE_ATTEMPTS + 1);
  });

  it("a double submit is harmless", async () => {
    const { jar, csrf } = await h.login("twice@example.com");
    const first = await h.postJson("/api/v1/account/delete", { confirm_email: "twice@example.com" }, { jar, csrf });
    expect(first.status).toBe(200);
    const second = await h.postJson("/api/v1/account/delete", { confirm_email: "twice@example.com" }, { jar, csrf });
    expect(second.status).toBe(401);
    expect(jobs()).toBe(0);
  });

  it("deletes the Stripe customer when checkout completes after the account was deleted", async () => {
    const { jar, csrf, accountId } = await h.login("late@example.com");
    await h.postJson("/api/v1/account/delete", { confirm_email: "late@example.com" }, { jar, csrf });
    const raw = JSON.stringify({
      id: "evt_late",
      type: "checkout.session.completed",
      data: { object: { client_reference_id: accountId, customer: "cus_late", subscription: "sub_late", payment_status: "paid", mode: "subscription", metadata: { account_id: accountId, plan: "pro" } } },
    });
    const sig = await signStripePayload(raw, h.env.STRIPE_WEBHOOK_SECRET!, Math.floor(h.clock.now / 1000));
    const res = await h.request("/api/v1/billing/stripe/webhook", { method: "POST", body: raw, headers: { "content-type": "application/json", "stripe-signature": sig } });
    expect(res.status).toBe(200);
    expect(stripeDeletes).toContain("DELETE /v1/customers/cus_late");
    expect(brain.erase).toHaveLength(1); // only the original deletion
    expect(jobs()).toBe(0);
  });

  it("never deletes a Stripe customer that still belongs to an existing account", async () => {
    const { accountId } = await h.login("owner2@example.com");
    h.db.raw.prepare("UPDATE accounts SET stripe_customer_id = 'cus_kept' WHERE id = ?").run(accountId);
    const raw = JSON.stringify({
      id: "evt_ghost",
      type: "checkout.session.completed",
      data: { object: { client_reference_id: "acct_gone", customer: "cus_kept", payment_status: "paid", mode: "subscription", metadata: { account_id: "acct_gone", plan: "pro" } } },
    });
    const sig = await signStripePayload(raw, h.env.STRIPE_WEBHOOK_SECRET!, Math.floor(h.clock.now / 1000));
    expect((await h.request("/api/v1/billing/stripe/webhook", { method: "POST", body: raw, headers: { "content-type": "application/json", "stripe-signature": sig } })).status).toBe(200);
    expect(stripeDeletes).toEqual([]);
    expect(jobs()).toBe(0);
  });

  it("an admin can export and delete a person's data by email after verifying them", async () => {
    const admin = await createHarness({ ADMIN_EMAILS: "ops@example.com" });
    admin.mock.on("https://brain.test/", () => json({ ok: true }));
    const person = await admin.login("person@example.com");
    const ops = await admin.login("ops@example.com");
    expect((await admin.postJson("/api/v1/admin/privacy/export", { email: "person@example.com" }, { jar: person.jar, csrf: person.csrf })).status).toBe(403);
    const exp = await admin.postJson("/api/v1/admin/privacy/export", { email: "Person@Example.com" }, { jar: ops.jar, csrf: ops.csrf });
    expect(exp.status).toBe(200);
    expect(((await exp.json()) as { user: { email: string } }).user.email).toBe("person@example.com");
    expect((await admin.postJson("/api/v1/admin/privacy/delete", { email: "person@example.com", confirm_email: "x@example.com" }, { jar: ops.jar, csrf: ops.csrf })).status).toBe(400);
    const del = await admin.postJson("/api/v1/admin/privacy/delete", { email: "person@example.com", confirm_email: "person@example.com" }, { jar: ops.jar, csrf: ops.csrf });
    expect(await del.json()).toEqual({ deleted: true });
    expect(admin.db.get("SELECT 1 AS x FROM users WHERE email = 'person@example.com'")).toBeUndefined();
    expect(admin.db.get("SELECT 1 AS x FROM users WHERE email = 'ops@example.com'")).toBeDefined();
  });

  it("ignores a checkout for an unknown account that this app did not create", async () => {
    for (const [i, obj] of [
      { client_reference_id: "acct_other", customer: "cus_other", payment_status: "paid", mode: "payment", metadata: { account_id: "acct_other", plan: "pro" } },
      { client_reference_id: "acct_other", customer: "cus_other", payment_status: "paid", mode: "subscription", metadata: { plan: "pro" } },
      { client_reference_id: "acct_other", customer: "cus_other", payment_status: "paid", mode: "subscription", metadata: { account_id: "acct_other", plan: "enterprise" } },
      { customer: "cus_other", payment_status: "paid", mode: "subscription", metadata: { account_id: "acct_other", plan: "pro" } },
    ].entries()) {
      const raw = JSON.stringify({ id: `evt_other_${i}`, type: "checkout.session.completed", data: { object: obj } });
      const sig = await signStripePayload(raw, h.env.STRIPE_WEBHOOK_SECRET!, Math.floor(h.clock.now / 1000));
      expect((await h.request("/api/v1/billing/stripe/webhook", { method: "POST", body: raw, headers: { "content-type": "application/json", "stripe-signature": sig } })).status).toBe(200);
    }
    expect(stripeDeletes).toEqual([]);
    expect(jobs()).toBe(0);
  });

  it("admin privacy endpoints refuse non-admins, bad CSRF, a foreign Origin, and self-deletion", async () => {
    const admin = await createHarness({ ADMIN_EMAILS: "ops@example.com" });
    admin.mock.on("https://brain.test/", () => json({ ok: true }));
    const person = await admin.login("person@example.com");
    const ops = await admin.login("ops@example.com");
    const body = { email: "person@example.com", confirm_email: "person@example.com" };
    expect((await admin.postJson("/api/v1/admin/privacy/delete", body, { jar: person.jar, csrf: person.csrf })).status).toBe(403);
    expect((await admin.postJson("/api/v1/admin/privacy/delete", body)).status).toBe(401);
    expect((await admin.postJson("/api/v1/admin/privacy/delete", body, { jar: ops.jar, csrf: "wrong" })).status).toBe(403);
    expect((await admin.postJson("/api/v1/admin/privacy/export", { email: "person@example.com" }, { jar: ops.jar, csrf: "wrong" })).status).toBe(403);
    expect((await admin.postJson("/api/v1/admin/privacy/delete", body, { jar: ops.jar, csrf: ops.csrf, headers: { origin: "https://evil.example" } })).status).toBe(403);
    const self = await admin.postJson("/api/v1/admin/privacy/delete", { email: "ops@example.com", confirm_email: "ops@example.com" }, { jar: ops.jar, csrf: ops.csrf });
    expect(self.status).toBe(400);
    expect(admin.db.get("SELECT 1 AS x FROM users WHERE email = 'person@example.com'")).toBeDefined();
    expect(admin.db.get("SELECT 1 AS x FROM users WHERE email = 'ops@example.com'")).toBeDefined();
  });
});

describe("brainEraseSeat", () => {
  const target = { tenantId: "t1", seatId: "s1" };
  const ok204: typeof fetch = async () => new Response(null, { status: 204 });
  const env = { TAMMA_BRAIN_URL: "https://brain.test/", TAMMA_BRAIN_ADMIN_TOKEN: "t" } as unknown as Env;
  const reply = (body: unknown): typeof fetch => async () => Response.json(body);
  it("is done only when the router says the erase was logged", async () => {
    expect(await brainEraseSeat(env, reply({ erased: true, logged: true }), target)).toBe("done");
  });
  it("retries a 2xx without logged: true (gateway reached directly, so a restore could undo it)", async () => {
    expect(await brainEraseSeat(env, reply({ erased: true }), target)).toBe("retry");
    expect(await brainEraseSeat(env, reply({ erased: true, logged: "true" }), target)).toBe("retry");
    expect(await brainEraseSeat(env, ok204, target)).toBe("retry");
  });
  it("retries a 2xx whose body is not JSON (it may come from the wrong host)", async () => {
    const okHtml: typeof fetch = async () => new Response("<html>parked</html>", { status: 200 });
    expect(await brainEraseSeat(env, okHtml, target)).toBe("retry");
  });
  it("counts a fully unconfigured brain as holding nothing, but retries a half-configured one", async () => {
    expect(await brainEraseSeat({} as unknown as Env, ok204, target)).toBe("done");
    expect(await brainEraseSeat({ TAMMA_BRAIN_URL: "https://brain.test/" } as unknown as Env, ok204, target)).toBe("retry");
    expect(await brainEraseSeat({ TAMMA_BRAIN_ADMIN_TOKEN: "t" } as unknown as Env, ok204, target)).toBe("retry");
  });
});
