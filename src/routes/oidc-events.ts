/**
 * What the OpenID Connect sign-in service tells this site about a person,
 * pushed to us (no polling). Both endpoints are off (404) until `OIDC_ISSUER`
 * is set.
 *
 *   POST /auth/oidc/events              (RFC 8935 push of RFC 8417 SETs)
 *        body: the SET, Content-Type application/secevent+jwt
 *        → 202 applied or ignored; 400 {err, description} refused for good;
 *          503 try again later.
 *   POST /auth/oidc/backchannel-logout  (OIDC Back-Channel Logout 1.0)
 *        form: logout_token
 *        → 200 done; 400 {error} refused; 503 try again later.
 *
 * Every token is verified against the service's JWKS (ES256, `iss`, `aud`,
 * `iat`) and used once (`jti`). An access token can't pass as either.
 *
 * Account events (the service's `seq` orders them per person; an older one
 * is ignored):
 *   account-disabled, account-purged → every session, Desktop device and
 *     device refresh token of the linked person ends now, tamma-brain revokes
 *     the devices (queued and retried), and the identity is marked disabled:
 *     signing in with any method, the Desktop exchange and device refresh are
 *     refused until account-enabled. Only account-purged also erases the
 *     Brain seat; a suspension keeps the person's Brain data.
 *     The identity change and the revocation are one D1 batch: a failure
 *     applies neither, so the service's retry does both.
 *   account-enabled → the identity is no longer disabled.
 *   verification, account-export-requested → nothing to do here.
 * A back-channel logout ends sessions and devices the same way (the Brain
 * seat is kept), without disabling the identity: the person can sign in again.
 *
 * An event about someone with no account here is accepted and ignored, so the
 * answer never says who has an account. Logs carry closed codes only.
 */
import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { readFields, str } from "../lib/http";
import { discover, OidcDiscoveryError, oidcConfig, verifierFor, type OidcConfig } from "../lib/oidc";
import { MAX_EVENT_AGE_S, OidcTokenError, type OidcSecurityEvent } from "../lib/oidc-jwt";
import { planRevoke, runRevokeJob } from "../lib/oidc-revoke";

export const oidcEventRoutes = new Hono<AppEnv>();

const MAX_TOKEN_BYTES = 16 * 1024;

export const EVENT_URIS = {
  disabled: "https://schemas.openid.net/secevent/risc/event-type/account-disabled",
  enabled: "https://schemas.openid.net/secevent/risc/event-type/account-enabled",
  purged: "https://schemas.openid.net/secevent/risc/event-type/account-purged",
  exportRequested: "https://alummahnow.dev/events/account-export-requested",
  verification: "https://schemas.openid.net/secevent/ssf/event-type/verification",
} as const;

const KNOWN_EVENTS = new Set<string>(Object.values(EVENT_URIS));

type SetErr = "invalid_request" | "invalid_key" | "invalid_issuer" | "invalid_audience";

/** RFC 8935 §2.3 error answer: permanent; the sender won't retry. */
function setRefused(c: Ctx, err: SetErr, description: string) {
  return c.json({ err, description }, 400);
}

/** Try again later: the service's keys couldn't be read, or were read too recently to read again. */
function unavailable(e: unknown): boolean {
  return (
    e instanceof OidcDiscoveryError ||
    (e instanceof OidcTokenError && (e.code === "jwks_unavailable" || e.code === "jwks_cooldown"))
  );
}

async function readCapped(c: Ctx): Promise<string | null> {
  if (Number(c.req.header("content-length") ?? "0") > MAX_TOKEN_BYTES) return null;
  const text = await c.req.text();
  return text.length > MAX_TOKEN_BYTES ? null : text.trim();
}

/**
 * Uses a token id once. False if it was seen before. Kept a second past the
 * last moment the token's `iat` is accepted, so it can't come back at the edge.
 */
async function useJti(c: Ctx, key: string, iatS: number): Promise<boolean> {
  const r = await c.env.DB.prepare("INSERT OR IGNORE INTO device_proof_jtis (jti, expires_at) VALUES (?, ?)")
    .bind(key, (iatS + MAX_EVENT_AGE_S + 1) * 1000)
    .run();
  return (r.meta.changes ?? 0) === 1;
}

async function releaseJti(c: Ctx, key: string): Promise<void> {
  await c.env.DB.prepare("DELETE FROM device_proof_jtis WHERE jti = ?").bind(key).run();
}

type AccountChange = "disable" | "purge" | "enable";

/**
 * Applies an account event to the identity it names, in one D1 batch: the
 * identity's `disabled_at` and `seq`, and (for disable and purge) every
 * revocation. The `seq` check is part of the update, and each revocation
 * statement runs only if the identity is disabled when the batch runs, so a
 * stale or concurrent redelivery can't win. Returns what was applied and the
 * tamma-brain job to run once the batch has committed.
 */
async function applyAccountEvent(
  c: Ctx,
  cfg: OidcConfig,
  ev: OidcSecurityEvent & { subject: string },
  change: AccountChange,
): Promise<{ applied: boolean; jobId: string | null; userId: string | null }> {
  const db = c.env.DB;
  const now = c.var.deps.now();
  const method = await db
    .prepare("SELECT id, user_id, events_seq FROM login_methods WHERE kind = 'oidc' AND issuer = ? AND subject = ?")
    .bind(cfg.issuer, ev.subject)
    .first<{ id: string; user_id: string; events_seq: number | null }>();
  if (!method) return { applied: false, jobId: null, userId: null };
  if (ev.seq !== null && method.events_seq !== null && method.events_seq >= ev.seq) {
    return { applied: false, jobId: null, userId: method.user_id };
  }
  const update = db
    .prepare(
      `UPDATE login_methods SET disabled_at = ?, events_seq = COALESCE(?, events_seq)
        WHERE id = ? AND (? IS NULL OR events_seq IS NULL OR events_seq < ?)`,
    )
    .bind(change === "enable" ? null : now, ev.seq, method.id, ev.seq, ev.seq);
  if (change === "enable") {
    const [r] = await db.batch([update]);
    return { applied: (r?.meta?.changes ?? 0) === 1, jobId: null, userId: method.user_id };
  }
  const plan = await planRevoke(db, method.user_id, now, {
    eraseSeat: change === "purge",
    guard: { sql: "EXISTS (SELECT 1 FROM login_methods WHERE id = ? AND disabled_at IS NOT NULL)", binds: [method.id] },
  });
  const [r] = await db.batch([update, ...plan.statements]);
  const applied = (r?.meta?.changes ?? 0) === 1;
  return { applied, jobId: applied ? plan.jobId : null, userId: method.user_id };
}

oidcEventRoutes.post("/events", async (c) => {
  c.header("Cache-Control", "no-store");
  const cfg = oidcConfig(c.env);
  if (!cfg) return c.json({ error: "not_found" }, 404);
  const type = (c.req.header("content-type") ?? "").toLowerCase();
  if (!type.startsWith("application/secevent+jwt")) return setRefused(c, "invalid_request", "content type");
  const token = await readCapped(c);
  if (!token) return setRefused(c, "invalid_request", "body");

  const f = c.var.deps.fetch;
  const now = c.var.deps.now();
  let ev: OidcSecurityEvent;
  try {
    const ep = await discover(cfg.issuer, f, now);
    ev = await verifierFor(cfg.issuer, cfg.clientId, ep.jwks).verifySet(token, f, now, cfg.eventsClientId);
  } catch (e) {
    if (unavailable(e)) {
      console.error(`oidc event: ${(e as OidcTokenError | OidcDiscoveryError).code}`);
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
    const code = e instanceof OidcTokenError ? e.code : "other";
    console.error(`oidc event refused: ${code}`);
    if (code === "iss") return setRefused(c, "invalid_issuer", "issuer");
    if (code === "aud") return setRefused(c, "invalid_audience", "audience");
    if (code === "signature" || code === "alg") return setRefused(c, "invalid_key", "signature");
    return setRefused(c, "invalid_request", code);
  }
  if (!KNOWN_EVENTS.has(ev.event)) return setRefused(c, "invalid_request", "event");
  const informational = ev.event === EVENT_URIS.verification || ev.event === EVENT_URIS.exportRequested;
  // Checked before the token id is used, so a refused event never spends it.
  const subject = ev.subject;
  if (!informational && !subject) return setRefused(c, "invalid_request", "subject");

  const jtiKey = `set:${cfg.issuer}:${ev.jti}`;
  if (!(await useJti(c, jtiKey, ev.iat))) return setRefused(c, "invalid_request", "replayed");
  if (informational || !subject) return c.body(null, 202);

  const change: AccountChange = ev.event === EVENT_URIS.enabled ? "enable" : ev.event === EVENT_URIS.purged ? "purge" : "disable";
  let out;
  try {
    out = await applyAccountEvent(c, cfg, { ...ev, subject }, change);
  } catch {
    // Nothing was applied (one batch): let the service send it again.
    await releaseJti(c, jtiKey);
    console.error("oidc event: apply failed");
    return c.json({ error: "temporarily_unavailable" }, 503);
  }
  if (out.applied) {
    console.log(`oidc event applied: ${change}`);
    await runRevokeJob(c, out.jobId);
  }
  return c.body(null, 202);
});

oidcEventRoutes.post("/backchannel-logout", async (c) => {
  c.header("Cache-Control", "no-store");
  const cfg = oidcConfig(c.env);
  if (!cfg) return c.json({ error: "not_found" }, 404);
  const type = (c.req.header("content-type") ?? "").toLowerCase();
  const fields = type.startsWith("application/x-www-form-urlencoded") ? await readFields(c, MAX_TOKEN_BYTES) : null;
  const token = str(fields?.logout_token);
  if (!token) return c.json({ error: "invalid_request" }, 400);

  const f = c.var.deps.fetch;
  const now = c.var.deps.now();
  const audiences = [cfg.clientId, ...(cfg.desktopClientId ? [cfg.desktopClientId] : [])];
  let logout;
  try {
    const ep = await discover(cfg.issuer, f, now);
    logout = await verifierFor(cfg.issuer, cfg.clientId, ep.jwks).verifyLogoutToken(token, f, now, audiences);
  } catch (e) {
    if (unavailable(e)) {
      console.error(`oidc logout: ${(e as OidcTokenError | OidcDiscoveryError).code}`);
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
    console.error(`oidc logout refused: ${e instanceof OidcTokenError ? e.code : "other"}`);
    return c.json({ error: "invalid_request" }, 400);
  }
  const jtiKey = `logout:${cfg.issuer}:${logout.jti}`;
  if (!(await useJti(c, jtiKey, logout.iat))) return c.json({ error: "invalid_request" }, 400);

  const method = await c.env.DB.prepare("SELECT user_id FROM login_methods WHERE kind = 'oidc' AND issuer = ? AND subject = ?")
    .bind(cfg.issuer, logout.subject)
    .first<{ user_id: string }>();
  if (method) {
    let jobId: string | null;
    try {
      // A sign-out: sessions and devices end; the Brain seat and its data stay.
      const plan = await planRevoke(c.env.DB, method.user_id, now, { eraseSeat: false });
      if (plan.statements.length > 0) await c.env.DB.batch(plan.statements);
      jobId = plan.jobId;
    } catch {
      await releaseJti(c, jtiKey);
      console.error("oidc logout: apply failed");
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
    console.log("oidc logout applied");
    await runRevokeJob(c, jobId);
  }
  return c.body(null, 200);
});
