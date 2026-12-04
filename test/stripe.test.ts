import { beforeEach, describe, expect, it } from "vitest";
import { getKeyring, verifySeatJwt } from "../src/lib/seat";
import { signStripePayload, verifyStripeSignature } from "../src/lib/stripe";
import { createHarness, deviceKeyThumbprint, json, type Harness } from "./helpers/harness";

const SECRET = "whsec_test_dummy";

async function sendEvent(h: Harness, event: Record<string, unknown>, opts: { secret?: string; skewSec?: number; header?: string } = {}) {
  const raw = JSON.stringify(event);
  const ts = Math.floor(h.clock.now / 1000) + (opts.skewSec ?? 0);
  const header = opts.header ?? (await signStripePayload(raw, opts.secret ?? SECRET, ts));
  return h.request("/api/v1/billing/stripe/webhook", {
    method: "POST",
    body: raw,
    headers: { "content-type": "application/json", "stripe-signature": header },
  });
}

const account = (h: Harness, id: string) =>
  h.db.get<{ seat_tier: string; tamma_ai_enabled: number; subscription_status: string | null; stripe_customer_id: string | null; stripe_subscription_id: string | null; current_period_end: number | null }>(
    "SELECT * FROM accounts WHERE id = ?",
    id,
  )!;

const subEvent = (id: string, type: string, sub: Record<string, unknown>) => ({ id, type, data: { object: sub } });

describe("Stripe-Signature verification", () => {
  it("accepts a valid signature, rejects wrong secret, tampering and ±5 min skew", async () => {
    const now = Date.UTC(2026, 10, 29);
    const ts = Math.floor(now / 1000);
    const body = '{"id":"evt_1"}';
    const header = await signStripePayload(body, SECRET, ts);
    expect(await verifyStripeSignature(body, header, SECRET, now)).toBe(true);
    expect(await verifyStripeSignature(body, `${header},v1=${"0".repeat(64)}`, SECRET, now)).toBe(true); // multiple v1
    expect(await verifyStripeSignature(body, header, "whsec_other", now)).toBe(false);
    expect(await verifyStripeSignature(`${body} `, header, SECRET, now)).toBe(false);
    expect(await verifyStripeSignature(body, header, SECRET, now + 301_000)).toBe(false);
    expect(await verifyStripeSignature(body, header, SECRET, now - 301_000)).toBe(false);
    expect(await verifyStripeSignature(body, `t=${ts}`, SECRET, now)).toBe(false);
    expect(await verifyStripeSignature(body, undefined, SECRET, now)).toBe(false);
    expect(await verifyStripeSignature(body, "garbage", SECRET, now)).toBe(false);
  });
});

describe("Stripe webhook → account entitlement", () => {
  let h: Harness;
  let accountId: string;
  beforeEach(async () => {
    h = await createHarness();
    ({ accountId } = await h.login("buyer@example.com"));
  });

  it("rejects bad signatures and stale timestamps without side effects", async () => {
    const ev = subEvent("evt_bad", "customer.subscription.created", { id: "sub_1", customer: "cus_1", status: "active", metadata: { account_id: accountId }, items: { data: [{ price: { id: "price_pro" } }] } });
    expect((await sendEvent(h, ev, { secret: "whsec_wrong" })).status).toBe(400);
    expect((await sendEvent(h, ev, { skewSec: -600 })).status).toBe(400);
    expect(account(h, accountId).seat_tier).toBe("free");
    expect(h.db.get("SELECT 1 FROM stripe_events")).toBeUndefined();
  });

  it("checkout.session.completed + subscription.created upgrade to Pro with tamma_ai_enabled", async () => {
    const checkout = {
      id: "evt_cs",
      type: "checkout.session.completed",
      data: { object: { client_reference_id: accountId, customer: "cus_123", subscription: "sub_123", payment_status: "paid", metadata: { account_id: accountId, plan: "pro" } } },
    };
    expect((await sendEvent(h, checkout)).status).toBe(200);
    expect(account(h, accountId)).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: 1, stripe_customer_id: "cus_123", stripe_subscription_id: "sub_123" });

    const periodEnd = Math.floor(h.clock.now / 1000) + 30 * 86400;
    const created = subEvent("evt_sub_created", "customer.subscription.created", {
      id: "sub_123", customer: "cus_123", status: "active", metadata: { account_id: accountId },
      items: { data: [{ price: { id: "price_pro" }, current_period_end: periodEnd }] },
    });
    expect((await sendEvent(h, created)).status).toBe(200);
    expect(account(h, accountId)).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: 1, subscription_status: "active", current_period_end: periodEnd * 1000 });

    // /api/v1/me and refreshed seat tokens see it live.
    const me = (await (await h.request("/api/v1/me", { jar: (await h.login("buyer@example.com")).jar })).json()) as { account: { seat_tier: string; tamma_ai_enabled: boolean } };
    expect(me.account).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });
  });

  it("is idempotent: a replayed event id is acknowledged but not re-applied", async () => {
    const up = subEvent("evt_dupe", "customer.subscription.updated", { id: "sub_9", customer: "cus_9", status: "active", metadata: { account_id: accountId }, items: { data: [{ price: { id: "price_team" } }] } });
    expect(await (await sendEvent(h, up)).json()).toEqual({ received: true });
    expect(account(h, accountId).seat_tier).toBe("team");
    // Manually change state; replaying the same event id must not clobber it.
    h.db.raw.prepare("UPDATE accounts SET seat_tier = 'pro' WHERE id = ?").run(accountId);
    expect(await (await sendEvent(h, up)).json()).toEqual({ received: true, duplicate: true });
    expect(account(h, accountId).seat_tier).toBe("pro");
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM stripe_events")!.n).toBe(1);
  });

  it("subscription.deleted downgrades D1 to free/0 and refreshes to Lite (beta off) or Pro (beta on)", async () => {
    const enrollAndCancel = async (harness: Harness, email: string) => {
      const login = await harness.login(email);
      const jkt = await deviceKeyThumbprint();
      const deviceId = "stripe-cancel-dev-1";
      const started = (await (
        await harness.postJson("/api/v1/device/start", { device_id: deviceId, key_thumbprint: jkt })
      ).json()) as { device_code: string; user_code: string };
      await harness.postJson("/api/v1/device/approve", { user_code: started.user_code }, { jar: login.jar, csrf: login.csrf });
      await sendEvent(
        harness,
        subEvent("evt_a", "customer.subscription.created", {
          id: "sub_1",
          customer: "cus_1",
          status: "active",
          metadata: { account_id: login.accountId },
          items: { data: [{ price: { id: "price_pro" } }] },
        }),
      );
      expect(account(harness, login.accountId)).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: 1 });
      harness.clock.now += 5000;
      const approved = (await (
        await harness.postJson("/api/v1/device/poll", { device_code: started.device_code, device_id: deviceId, key_thumbprint: jkt })
      ).json()) as { refresh_token: string };

      await sendEvent(harness, subEvent("evt_b", "customer.subscription.deleted", { id: "sub_1", customer: "cus_1", status: "canceled", metadata: {} }));
      expect(account(harness, login.accountId)).toMatchObject({
        seat_tier: "free",
        tamma_ai_enabled: 0,
        subscription_status: "canceled",
        stripe_subscription_id: "sub_1",
      });

      const refreshRes = await harness.postJson("/api/v1/token/refresh", {
        refresh_token: approved.refresh_token,
        device_id: deviceId,
        key_thumbprint: jkt,
      });
      expect(refreshRes.status).toBe(200);
      const refreshed = (await refreshRes.json()) as { seat_jwt: string; seat_tier: string; tamma_ai_enabled: boolean };
      const ring = await getKeyring(harness.env.SEAT_SIGNING_KEYS_JSON);
      const claims = await verifySeatJwt(refreshed.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: harness.clock.now });
      return { refreshed, claims };
    };

    // BETA_PROGRAM off: canceled account stores free/0 in D1 and refreshes to Tamma AI Lite (free + true).
    const offH = await createHarness({ BETA_PROGRAM: "" });
    const off = await enrollAndCancel(offH, "cancel-off@example.com");
    expect(off.refreshed).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true });
    expect(off.claims).toMatchObject({ seat_tier: "free", tamma_ai_enabled: true });

    // BETA_PROGRAM on: canceled account still stores free/0 in D1, and beta override lifts refreshed JWT to pro + true.
    const onH = await createHarness({ BETA_PROGRAM: "on" });
    const on = await enrollAndCancel(onH, "cancel-on@example.com");
    expect(on.refreshed).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });
    expect(on.claims).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: true });
  });

  it("ignores out-of-order events: a stale 'active' update cannot re-entitle after deletion", async () => {
    const t = Math.floor(h.clock.now / 1000);
    const active = (id: string, created: number) => ({
      ...subEvent(id, "customer.subscription.updated", { id: "sub_1", customer: "cus_1", status: "active", metadata: { account_id: accountId }, items: { data: [{ price: { id: "price_pro" } }] } }),
      created,
    });
    await sendEvent(h, active("evt_1", t - 100));
    await sendEvent(h, { ...subEvent("evt_del", "customer.subscription.deleted", { id: "sub_1", customer: "cus_1", status: "canceled" }), created: t });
    expect(account(h, accountId)).toMatchObject({ seat_tier: "free", tamma_ai_enabled: 0 });
    // Delivered late (older created) — and even a newer-stamped replay of the canceled id — must not re-grant.
    await sendEvent(h, active("evt_late", t - 50));
    await sendEvent(h, active("evt_newer", t + 50));
    expect(account(h, accountId)).toMatchObject({ seat_tier: "free", tamma_ai_enabled: 0, subscription_status: "canceled" });
    // A genuinely new subscription still upgrades.
    await sendEvent(h, { ...subEvent("evt_new", "customer.subscription.created", { id: "sub_2", customer: "cus_1", status: "active", items: { data: [{ price: { id: "price_team" } }] } }), created: t + 60 });
    expect(account(h, accountId)).toMatchObject({ seat_tier: "team", tamma_ai_enabled: 1, stripe_subscription_id: "sub_2" });
  });

  it("ignores an older past_due/unpaid event after a newer active one", async () => {
    const t = Math.floor(h.clock.now / 1000);
    await sendEvent(h, { ...subEvent("evt_a", "customer.subscription.updated", { id: "sub_1", customer: "cus_1", status: "active", metadata: { account_id: accountId }, items: { data: [{ price: { id: "price_pro" } }] } }), created: t });
    await sendEvent(h, { ...subEvent("evt_b", "customer.subscription.updated", { id: "sub_1", customer: "cus_1", status: "unpaid", items: { data: [{ price: { id: "price_pro" } }] } }), created: t - 10 });
    expect(account(h, accountId)).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: 1, subscription_status: "active" });
  });

  it("ignores deletion of a superseded subscription", async () => {
    await sendEvent(h, subEvent("evt_a", "customer.subscription.created", { id: "sub_new", customer: "cus_1", status: "active", metadata: { account_id: accountId }, items: { data: [{ price: { id: "price_team" } }] } }));
    await sendEvent(h, subEvent("evt_b", "customer.subscription.deleted", { id: "sub_old", customer: "cus_1", status: "canceled" }));
    expect(account(h, accountId)).toMatchObject({ seat_tier: "team", tamma_ai_enabled: 1 });
  });

  it("subscription.updated to unpaid downgrades; invoice.payment_failed keeps access while retrying, downgrades on final failure", async () => {
    await sendEvent(h, subEvent("evt_1", "customer.subscription.created", { id: "sub_1", customer: "cus_1", status: "active", metadata: { account_id: accountId }, items: { data: [{ price: { id: "price_pro" } }] } }));
    await sendEvent(h, { id: "evt_2", type: "invoice.payment_failed", data: { object: { customer: "cus_1", subscription: "sub_1", next_payment_attempt: 1_900_000_000 } } });
    expect(account(h, accountId)).toMatchObject({ seat_tier: "pro", tamma_ai_enabled: 1, subscription_status: "past_due" });
    await sendEvent(h, { id: "evt_3", type: "invoice.payment_failed", data: { object: { customer: "cus_1", subscription: "sub_1", next_payment_attempt: null } } });
    expect(account(h, accountId)).toMatchObject({ seat_tier: "free", tamma_ai_enabled: 0, subscription_status: "unpaid" });

    await sendEvent(h, subEvent("evt_4", "customer.subscription.updated", { id: "sub_1", customer: "cus_1", status: "active", items: { data: [{ price: { id: "price_pro" } }] } }));
    expect(account(h, accountId).seat_tier).toBe("pro");
    await sendEvent(h, subEvent("evt_5", "customer.subscription.updated", { id: "sub_1", customer: "cus_1", status: "unpaid", items: { data: [{ price: { id: "price_pro" } }] } }));
    expect(account(h, accountId)).toMatchObject({ seat_tier: "free", tamma_ai_enabled: 0 });
  });
});

describe("Checkout & portal sessions", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  it("creates a subscription Checkout Session bound to the account (session + CSRF)", async () => {
    let sent: URLSearchParams | undefined;
    let auth: string | null = null;
    h.mock.on("https://api.stripe.com/v1/checkout/sessions", (_u, init) => {
      sent = new URLSearchParams(String(init?.body));
      auth = new Headers(init?.headers).get("authorization");
      return json({ id: "cs_test_1", url: "https://checkout.stripe.com/c/pay/cs_test_1" });
    });
    const { jar, csrf, accountId } = await h.login("pay@example.com");
    expect((await h.postJson("/api/v1/billing/checkout", { plan: "pro" })).status).toBe(401);
    expect((await h.postJson("/api/v1/billing/checkout", { plan: "pro" }, { jar })).status).toBe(403);
    expect((await h.postJson("/api/v1/billing/checkout", { plan: "gold" }, { jar, csrf })).status).toBe(400);
    const res = await h.postJson("/api/v1/billing/checkout", { plan: "pro" }, { jar, csrf });
    expect(await res.json()).toEqual({ id: "cs_test_1", url: "https://checkout.stripe.com/c/pay/cs_test_1" });
    expect(auth).toBe("Bearer sk_test_dummy");
    expect(sent?.get("mode")).toBe("subscription");
    expect(sent?.get("line_items[0][price]")).toBe("price_pro");
    expect(sent?.get("client_reference_id")).toBe(accountId);
    expect(sent?.get("metadata[account_id]")).toBe(accountId);
    expect(sent?.get("subscription_data[metadata][account_id]")).toBe(accountId);
    expect(sent?.get("customer_email")).toBe("pay@example.com");
    expect(sent?.get("success_url")).toBe("https://desktop.test/account?checkout=success");

    // No-JS form posts get a 303 to Stripe.
    const form = await h.postForm("/api/v1/billing/checkout", { plan: "team", csrf_token: csrf }, { jar });
    expect(form.status).toBe(303);
    expect(form.headers.get("location")).toBe("https://checkout.stripe.com/c/pay/cs_test_1");
  });

  it("refuses non-Stripe redirect URLs from upstream", async () => {
    h.mock.on("https://api.stripe.com/v1/checkout/sessions", () => json({ id: "cs", url: "https://evil.example/" }));
    const { jar, csrf } = await h.login();
    expect((await h.postJson("/api/v1/billing/checkout", { plan: "pro" }, { jar, csrf })).status).toBe(502);
  });

  it("creates a Billing Portal session for customers only", async () => {
    h.mock.on("https://api.stripe.com/v1/billing_portal/sessions", (_u, init) => {
      const b = new URLSearchParams(String(init?.body));
      return json({ url: `https://billing.stripe.com/p/session/${b.get("customer")}` });
    });
    const { jar, csrf, accountId } = await h.login();
    expect((await h.postJson("/api/v1/billing/portal", {}, { jar, csrf })).status).toBe(409);
    h.db.raw.prepare("UPDATE accounts SET stripe_customer_id = 'cus_77' WHERE id = ?").run(accountId);
    const res = await h.postJson("/api/v1/billing/portal", {}, { jar, csrf });
    expect(await res.json()).toEqual({ url: "https://billing.stripe.com/p/session/cus_77" });
  });
});
