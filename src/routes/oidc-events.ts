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
 *     the devices and erases the seat (queued and retried), and the identity
 *     is marked disabled: signing in with it, the Desktop exchange and device
 *     refresh are refused until account-enabled.
 *   account-enabled → the identity is no longer disabled.
 *   verification, account-export-requested → nothing to do here.
 * A back-channel logout ends sessions and devices the same way, without
 * disabling the identity: the person can sign in again.
 *
 * An event about someone with no account here is accepted and ignored, so the
 * answer never says who has an account. Logs carry closed codes only.
 */
import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { readFields, str } from "../lib/http";
import { discover, OidcDiscoveryError, oidcConfig, verifierFor, type OidcConfig } from "../lib/oidc";
import { MAX_EVENT_AGE_S, OidcTokenError, type OidcSecurityEvent } from "../lib/oidc-jwt";
import { revokeUserAccess } from "../lib/oidc-revoke";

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

function unavailable(e: unknown): boolean {
  return (
    e instanceof OidcDiscoveryError ||
    (e instanceof OidcTokenError && (e.code === "jwks_unavailable" || e.code === "unknown_kid"))
  );
}

async function readCapped(c: Ctx): Promise<string | null> {
  if (Number(c.req.header("content-length") ?? "0") > MAX_TOKEN_BYTES) return null;
  const text = await c.req.text();
  return text.length > MAX_TOKEN_BYTES ? null : text.trim();
}

/** Uses a token id once. False if it was seen before. */
async function useJti(c: Ctx, key: string, iatS: number): Promise<boolean> {
  const r = await c.env.DB.prepare("INSERT OR IGNORE INTO device_proof_jtis (jti, expires_at) VALUES (?, ?)")
    .bind(key, (iatS + MAX_EVENT_AGE_S) * 1000)
    .run();
  return (r.meta.changes ?? 0) === 1;
}

async function releaseJti(c: Ctx, key: string): Promise<void> {
  await c.env.DB.prepare("DELETE FROM device_proof_jtis WHERE jti = ?").bind(key).run();
}

/**
 * Applies an account event to the identity it names. The `seq` check and the
 * change are one statement, so a stale or concurrent redelivery can't win.
 * Returns the linked user when the event was applied.
 */
async function applyAccountEvent(c: Ctx, cfg: OidcConfig, ev: OidcSecurityEvent & { subject: string }, disable: boolean) {
  const r = await c.env.DB.prepare(
    `UPDATE login_methods SET disabled_at = ?, events_seq = COALESCE(?, events_seq)
      WHERE kind = 'oidc' AND issuer = ? AND subject = ?
        AND (? IS NULL OR events_seq IS NULL OR events_seq < ?)
      RETURNING user_id`,
  )
    .bind(disable ? c.var.deps.now() : null, ev.seq, cfg.issuer, ev.subject, ev.seq, ev.seq)
    .first<{ user_id: string }>();
  return r?.user_id ?? null;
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

  const jtiKey = `set:${cfg.issuer}:${ev.jti}`;
  if (!(await useJti(c, jtiKey, ev.iat))) return setRefused(c, "invalid_request", "replayed");

  if (ev.event === EVENT_URIS.verification || ev.event === EVENT_URIS.exportRequested) return c.body(null, 202);
  const subject = ev.subject;
  if (!subject) {
    await releaseJti(c, jtiKey);
    return setRefused(c, "invalid_request", "subject");
  }

  try {
    const disable = ev.event !== EVENT_URIS.enabled;
    const userId = await applyAccountEvent(c, cfg, { ...ev, subject }, disable);
    if (userId && disable) {
      const out = await revokeUserAccess(c, userId);
      console.log(`oidc event applied: disabled sessions=${out.sessions} devices=${out.devices}`);
    } else if (userId) {
      console.log("oidc event applied: enabled");
    }
  } catch {
    // Let the service send it again.
    await releaseJti(c, jtiKey);
    console.error("oidc event: apply failed");
    return c.json({ error: "temporarily_unavailable" }, 503);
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
    try {
      const out = await revokeUserAccess(c, method.user_id);
      console.log(`oidc logout applied: sessions=${out.sessions} devices=${out.devices}`);
    } catch {
      await releaseJti(c, jtiKey);
      console.error("oidc logout: apply failed");
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
  }
  return c.body(null, 200);
});
