/**
 * Standalone Tamma Desktop billing (Stripe). Separate Stripe products/prices
 * from Tamma SaaS; accounts here are Desktop accounts only.
 */
import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { origin, waitUntil } from "../context";
import { enqueueStripeCustomerErasure, runErasureJob } from "../lib/erasure";
import type { Env, SeatTier } from "../env";
import { apiError, isFormRequest, readFields } from "../lib/http";
import { csrfOk } from "../lib/session";
import { StripeError, stripePost, verifyStripeSignature } from "../lib/stripe";

type PaidPlan = "pro" | "team";

function priceFor(env: Env, plan: PaidPlan): string | undefined {
  return plan === "pro" ? env.STRIPE_PRICE_PRO : env.STRIPE_PRICE_TEAM;
}

export function planFromPrice(env: Env, priceId: unknown): PaidPlan | null {
  if (typeof priceId !== "string" || priceId.length === 0) return null;
  if (env.STRIPE_PRICE_PRO && priceId === env.STRIPE_PRICE_PRO) return "pro";
  if (env.STRIPE_PRICE_TEAM && priceId === env.STRIPE_PRICE_TEAM) return "team";
  return null;
}

/** Subscription statuses that keep the paid entitlement (past_due = Stripe is still retrying). */
const ENTITLED_STATUSES = new Set(["active", "trialing", "past_due"]);

function isStripeUrl(u: unknown, host: string): u is string {
  if (typeof u !== "string") return false;
  try {
    const url = new URL(u);
    return url.protocol === "https:" && url.hostname === host;
  } catch {
    return false;
  }
}

export const billingRoutes = new Hono<AppEnv>();

// --- checkout ------------------------------------------------------------------

billingRoutes.post("/checkout", async (c) => {
  const form = isFormRequest(c);
  const session = c.var.session;
  if (!session) return form ? c.redirect("/login?next=%2Fpricing", 303) : apiError(c, 401, "unauthenticated");
  const body = await readFields(c);
  if (!csrfOk(c, session, body)) return apiError(c, 403, "csrf");
  const plan = body?.plan;
  if (plan !== "pro" && plan !== "team") return apiError(c, 400, "invalid_plan");
  const price = priceFor(c.env, plan);
  if (!c.env.STRIPE_SECRET_KEY || !price) return apiError(c, 503, "billing_unavailable");
  if (session.seatTier !== "free" && session.subscriptionStatus && ENTITLED_STATUSES.has(session.subscriptionStatus)) {
    return form ? c.redirect("/account", 303) : apiError(c, 409, "already_subscribed");
  }
  const o = origin(c);
  const params: Record<string, string> = {
    mode: "subscription",
    "line_items[0][price]": price,
    "line_items[0][quantity]": "1",
    success_url: `${o}/account?checkout=success`,
    cancel_url: `${o}/pricing?checkout=cancel`,
    client_reference_id: session.accountId,
    "metadata[account_id]": session.accountId,
    "metadata[plan]": plan,
    "subscription_data[metadata][account_id]": session.accountId,
    "subscription_data[metadata][plan]": plan,
    allow_promotion_codes: "true",
  };
  if (session.stripeCustomerId) params.customer = session.stripeCustomerId;
  else params.customer_email = session.email;
  try {
    const cs = await stripePost<{ id: string; url?: string }>(
      c.var.deps.fetch,
      c.env.STRIPE_SECRET_KEY,
      "/v1/checkout/sessions",
      params,
    );
    if (!isStripeUrl(cs.url, "checkout.stripe.com")) return apiError(c, 502, "stripe_error");
    return form ? c.redirect(cs.url, 303) : c.json({ id: cs.id, url: cs.url });
  } catch (e) {
    if (e instanceof StripeError) return apiError(c, 502, "stripe_error");
    throw e;
  }
});

// --- portal ----------------------------------------------------------------------

billingRoutes.post("/portal", async (c) => {
  const form = isFormRequest(c);
  const session = c.var.session;
  if (!session) return form ? c.redirect("/login?next=%2Faccount", 303) : apiError(c, 401, "unauthenticated");
  const body = await readFields(c);
  if (!csrfOk(c, session, body)) return apiError(c, 403, "csrf");
  if (!c.env.STRIPE_SECRET_KEY) return apiError(c, 503, "billing_unavailable");
  if (!session.stripeCustomerId) return form ? c.redirect("/pricing", 303) : apiError(c, 409, "no_billing_account");
  try {
    const ps = await stripePost<{ url?: string }>(c.var.deps.fetch, c.env.STRIPE_SECRET_KEY, "/v1/billing_portal/sessions", {
      customer: session.stripeCustomerId,
      return_url: `${origin(c)}/account`,
    });
    if (!isStripeUrl(ps.url, "billing.stripe.com")) return apiError(c, 502, "stripe_error");
    return form ? c.redirect(ps.url, 303) : c.json({ url: ps.url });
  } catch (e) {
    if (e instanceof StripeError) return apiError(c, 502, "stripe_error");
    throw e;
  }
});

// --- webhook ---------------------------------------------------------------------

interface AccountRow {
  id: string;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  subscription_status: string | null;
}

interface StripeSubscription {
  id: string;
  customer?: string;
  status?: string;
  current_period_end?: number;
  metadata?: Record<string, string>;
  items?: { data?: Array<{ price?: { id?: string }; current_period_end?: number }> };
}

async function findAccount(c: Ctx, accountId: unknown, customerId: unknown): Promise<AccountRow | null> {
  if (typeof accountId === "string" && accountId.length > 0 && accountId.length <= 128) {
    const row = await c.env.DB.prepare("SELECT id, stripe_customer_id, stripe_subscription_id, subscription_status FROM accounts WHERE id = ?")
      .bind(accountId)
      .first<AccountRow>();
    if (row) return row;
  }
  if (typeof customerId === "string" && customerId.length > 0) {
    return c.env.DB.prepare("SELECT id, stripe_customer_id, stripe_subscription_id, subscription_status FROM accounts WHERE stripe_customer_id = ?")
      .bind(customerId)
      .first<AccountRow>();
  }
  return null;
}

async function setEntitlement(
  c: Ctx,
  accountId: string,
  eventCreated: number,
  fields: {
    tier?: SeatTier;
    customerId?: string | null;
    subscriptionId?: string | null;
    status?: string | null;
    periodEndMs?: number | null;
  },
) {
  const sets: string[] = ["updated_at = ?", "last_stripe_event_at = ?"];
  const binds: unknown[] = [c.var.deps.now(), eventCreated];
  if (fields.tier !== undefined) {
    sets.push("seat_tier = ?", "tamma_ai_enabled = ?");
    binds.push(fields.tier, fields.tier === "free" ? 0 : 1);
  }
  if (fields.customerId !== undefined) {
    sets.push("stripe_customer_id = COALESCE(?, stripe_customer_id)");
    binds.push(fields.customerId);
  }
  if (fields.subscriptionId !== undefined) {
    sets.push("stripe_subscription_id = ?");
    binds.push(fields.subscriptionId);
  }
  if (fields.status !== undefined) {
    sets.push("subscription_status = ?");
    binds.push(fields.status);
  }
  if (fields.periodEndMs !== undefined) {
    sets.push("current_period_end = ?");
    binds.push(fields.periodEndMs);
  }
  binds.push(accountId, eventCreated);
  // Out-of-order guard: Stripe does not guarantee delivery order, so an
  // event older than the newest one already applied must not win.
  await c.env.DB.prepare(
    `UPDATE accounts SET ${sets.join(", ")} WHERE id = ? AND (last_stripe_event_at IS NULL OR last_stripe_event_at <= ?)`,
  )
    .bind(...binds)
    .run();
}

async function handleSubscription(c: Ctx, ts: number, sub: StripeSubscription, deleted: boolean) {
  const account = await findAccount(c, sub.metadata?.account_id, sub.customer);
  if (!account) return;
  // Canceled is terminal in Stripe: nothing may re-entitle that subscription id.
  if (account.stripe_subscription_id === sub.id && account.subscription_status === "canceled") return;
  // Never let events for a superseded subscription clobber the current one.
  if (account.stripe_subscription_id && account.stripe_subscription_id !== sub.id && (deleted || !ENTITLED_STATUSES.has(sub.status ?? ""))) {
    return;
  }
  const item = sub.items?.data?.[0];
  const periodEnd = sub.current_period_end ?? item?.current_period_end;
  const periodEndMs = typeof periodEnd === "number" ? periodEnd * 1000 : null;
  if (deleted) {
    // Keep the canceled id recorded so stale events for it are rejected above.
    await setEntitlement(c, account.id, ts, { tier: "free", subscriptionId: sub.id, status: "canceled", periodEndMs, customerId: sub.customer ?? null });
    return;
  }
  const status = sub.status ?? "incomplete";
  const plan = planFromPrice(c.env, item?.price?.id) ?? (sub.metadata?.plan === "pro" || sub.metadata?.plan === "team" ? sub.metadata.plan : null);
  const tier: SeatTier | undefined = ENTITLED_STATUSES.has(status) ? (plan ?? undefined) : "free";
  if (ENTITLED_STATUSES.has(status) && !plan) console.error("stripe subscription with unknown price; tier unchanged");
  await setEntitlement(c, account.id, ts, { tier, subscriptionId: sub.id, status, periodEndMs, customerId: sub.customer ?? null });
}

async function handleCheckoutCompleted(
  c: Ctx,
  ts: number,
  cs: {
    client_reference_id?: string | null;
    customer?: string | null;
    subscription?: string | null;
    payment_status?: string;
    mode?: string;
    metadata?: Record<string, string>;
  },
) {
  const accountId = cs.client_reference_id ?? cs.metadata?.account_id;
  if (cs.client_reference_id && cs.metadata?.account_id && cs.client_reference_id !== cs.metadata.account_id) return;
  const account = await findAccount(c, accountId, null);
  if (!account) {
    await eraseOrphanCheckoutCustomer(c, cs);
    return;
  }
  const plan = cs.metadata?.plan === "pro" || cs.metadata?.plan === "team" ? cs.metadata.plan : null;
  const paid = cs.payment_status === "paid" || cs.payment_status === "no_payment_required";
  await setEntitlement(c, account.id, ts, {
    customerId: cs.customer ?? null,
    subscriptionId: cs.subscription ?? account.stripe_subscription_id,
    ...(paid && plan ? { tier: plan, status: "active" } : {}),
  });
  // The account may have been deleted between the lookup above and the
  // update (D1 runs these separately). Then the update matched nothing and
  // the deletion job read no customer id: delete the customer here.
  if (!(await findAccount(c, account.id, null))) await eraseOrphanCheckoutCustomer(c, cs);
}

/**
 * The account was deleted before (or while) Stripe finished checkout: delete
 * the customer Stripe just created (it holds the person's email). Never touch
 * a customer that still belongs to an existing account. Only act on sessions
 * this app created (both account markers, a plan, subscription mode), so a
 * checkout from another product on the same Stripe account is never touched.
 */
async function eraseOrphanCheckoutCustomer(
  c: Ctx,
  cs: { client_reference_id?: string | null; customer?: string | null; mode?: string; metadata?: Record<string, string> },
) {
  const ours =
    typeof cs.client_reference_id === "string" &&
    cs.client_reference_id.length > 0 &&
    cs.metadata?.account_id === cs.client_reference_id &&
    (cs.metadata?.plan === "pro" || cs.metadata?.plan === "team") &&
    cs.mode === "subscription";
  const owner =
    ours && typeof cs.customer === "string" && cs.customer.length > 0 ? await findAccount(c, null, cs.customer) : null;
  if (ours && !owner && typeof cs.customer === "string" && cs.customer.length > 0) {
    const jobId = await enqueueStripeCustomerErasure(c.env, cs.customer, c.var.deps.now());
    await waitUntil(c, runErasureJob(c.env, c.var.deps.fetch, jobId, c.var.deps.now()));
  }
}

async function handleInvoiceFailed(
  c: Ctx,
  ts: number,
  inv: {
    customer?: string;
    subscription?: string | null;
    next_payment_attempt?: number | null;
    parent?: { subscription_details?: { subscription?: string; metadata?: Record<string, string> } };
  },
) {
  const subId = inv.subscription ?? inv.parent?.subscription_details?.subscription ?? null;
  const account = await findAccount(c, inv.parent?.subscription_details?.metadata?.account_id, inv.customer);
  if (!account) return;
  if (subId && account.stripe_subscription_id && subId !== account.stripe_subscription_id) return;
  if (inv.next_payment_attempt === null || inv.next_payment_attempt === undefined) {
    // Final attempt failed (Stripe will not retry): downgrade now.
    await setEntitlement(c, account.id, ts, { tier: "free", status: "unpaid" });
  } else {
    // Stripe smart retries pending: keep access, flag the account.
    await setEntitlement(c, account.id, ts, { status: "past_due" });
  }
}

billingRoutes.post("/stripe/webhook", async (c) => {
  const secret = c.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) return apiError(c, 503, "billing_unavailable");
  const raw = await c.req.text();
  if (raw.length > 512 * 1024) return apiError(c, 400, "payload_too_large");
  const now = c.var.deps.now();
  if (!(await verifyStripeSignature(raw, c.req.header("stripe-signature"), secret, now))) {
    return apiError(c, 400, "invalid_signature");
  }
  let event: { id?: unknown; type?: unknown; created?: unknown; data?: { object?: unknown } };
  try {
    event = JSON.parse(raw);
  } catch {
    return apiError(c, 400, "invalid_payload");
  }
  if (typeof event.id !== "string" || typeof event.type !== "string" || !event.data?.object) {
    return apiError(c, 400, "invalid_payload");
  }
  const claim = await c.env.DB.prepare(
    "INSERT INTO stripe_events (event_id, event_type, processed_at) VALUES (?, ?, ?) ON CONFLICT(event_id) DO NOTHING",
  )
    .bind(event.id, event.type, now)
    .run();
  if ((claim.meta.changes ?? 0) === 0) return c.json({ received: true, duplicate: true });

  const obj = event.data.object as never;
  // Event creation time orders state changes; fall back to receipt time.
  const ts = typeof event.created === "number" && Number.isInteger(event.created) ? event.created : Math.floor(now / 1000);
  try {
    switch (event.type) {
      case "checkout.session.completed":
        await handleCheckoutCompleted(c, ts, obj);
        break;
      case "customer.subscription.created":
      case "customer.subscription.updated":
        await handleSubscription(c, ts, obj, false);
        break;
      case "customer.subscription.deleted":
        await handleSubscription(c, ts, obj, true);
        break;
      case "invoice.payment_failed":
        await handleInvoiceFailed(c, ts, obj);
        break;
      default:
        break; // acknowledged, ignored
    }
  } catch (e) {
    // Release the idempotency claim so Stripe's retry can reprocess.
    await c.env.DB.prepare("DELETE FROM stripe_events WHERE event_id = ?").bind(event.id).run();
    console.error(`stripe webhook processing failed for ${event.type}`);
    throw e;
  }
  return c.json({ received: true });
});
