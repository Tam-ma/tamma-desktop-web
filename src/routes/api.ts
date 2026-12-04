import { Hono } from "hono";
import { deleteCookie } from "hono/cookie";
import type { AppEnv } from "../context";
import { isBetaOn } from "../lib/beta";
import { buildAccountExport, deleteAccount } from "../lib/erasure";
import { apiError, isFormRequest, readFields, str } from "../lib/http";
import { AUDIENCE, DEFAULT_ISSUER, getKeyring, SeatKeyConfigError } from "../lib/seat";
import { FRESH_SIGN_IN_WINDOW_MS } from "../lib/action-levels";
import { csrfOk, isFreshSignIn, SESSION_COOKIE } from "../lib/session";
import { listMethods, removeMethod } from "../lib/users";
import { isValidId } from "../lib/validate";

export const meRoutes = new Hono<AppEnv>();

/** Current user, account entitlement and connected devices. Never returns hashes or tokens. */
meRoutes.get("/me", async (c) => {
  c.header("Cache-Control", "no-store");
  const s = c.var.session;
  if (!s) return c.json({ error: "unauthenticated" }, 401);
  const { results } = await c.env.DB.prepare(
    `SELECT device_id, label, key_thumbprint, last_seen_at, created_at FROM desktop_devices
      WHERE account_id = ? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 100`,
  )
    .bind(s.accountId)
    .all<{ device_id: string; label: string | null; key_thumbprint: string; last_seen_at: number | null; created_at: number }>();
  const methods = await listMethods(c.env.DB, s.userId);
  return c.json({
    user: {
      id: s.userId,
      email: s.email,
      display_name: s.displayName,
      avatar_url: s.avatarUrl,
      // Kinds only (github, oidc, google, email): never a provider id.
      login_methods: methods.map((m) => ({ id: m.id, kind: m.kind, created_at: m.created_at })),
    },
    account: {
      id: s.accountId,
      seat_tier: s.seatTier,
      effective_seat_tier: isBetaOn(c.env) && s.seatTier === "free" ? "pro" : s.seatTier,
      // Free seats are entitled to Tamma AI Lite (and beta lifts them to Pro);
      // paid seats reflect the stored billing flag.
      tamma_ai_enabled: s.seatTier === "free" ? true : s.tammaAiEnabled,
      subscription_status: s.subscriptionStatus,
      current_period_end: s.currentPeriodEnd,
    },
    devices: results.map((d) => ({
      device_id: d.device_id,
      label: d.label,
      key_thumbprint: d.key_thumbprint,
      last_seen_at: d.last_seen_at,
      created_at: d.created_at,
    })),
  });
});

/**
 * Download everything this service holds about the signed-in person as JSON
 * (GDPR access + portability, CCPA right to know).
 */
meRoutes.get("/account/export", async (c) => {
  c.header("Cache-Control", "no-store");
  const s = c.var.session;
  if (!s) return isFormRequest(c) ? c.redirect("/login?next=%2Faccount", 302) : apiError(c, 401, "unauthenticated");
  const data = await buildAccountExport(c, s);
  c.header("Content-Disposition", 'attachment; filename="tamma-desktop-account.json"');
  return c.json(data);
});

/**
 * Delete the signed-in person's account (GDPR erasure, CCPA right to delete).
 * Requires the CSRF token and, as a guard against accidents, the account's
 * email typed into `confirm_email`.
 */
meRoutes.post("/account/delete", async (c) => {
  const form = isFormRequest(c);
  const s = c.var.session;
  if (!s) return form ? c.redirect("/login?next=%2Faccount", 303) : apiError(c, 401, "unauthenticated");
  const body = await readFields(c);
  if (!csrfOk(c, s, body)) return apiError(c, 403, "csrf");
  const typed = (str(body?.confirm_email) ?? "").trim().toLowerCase();
  if (typed !== s.email.toLowerCase()) {
    return form ? c.redirect("/account?err=delete_confirm", 303) : apiError(c, 400, "confirm_email_mismatch");
  }
  await deleteAccount(c, s);
  deleteCookie(c, SESSION_COOKIE, { path: "/", secure: true });
  return form ? c.redirect("/?deleted=1", 303) : c.json({ deleted: true });
});

/**
 * Remove one of the signed-in person's login methods. Needs the CSRF token and
 * a fresh sign-in, so a stolen session cookie can't strip the owner's own
 * methods. The last method always stays.
 */
meRoutes.post("/account/login-methods/:methodId/remove", async (c) => {
  const form = isFormRequest(c);
  const s = c.var.session;
  if (!s) return form ? c.redirect("/login?next=%2Faccount", 303) : apiError(c, 401, "unauthenticated");
  const body = await readFields(c);
  if (!csrfOk(c, s, body)) return apiError(c, 403, "csrf");
  const done = (notice: string, status: 200 | 403 | 404 | 409) =>
    form ? c.redirect(`/account?methods=${notice}#sign-in-methods`, 303) : c.json(status === 200 ? { ok: true } : { error: notice }, status);
  if (!isFreshSignIn(s, c.var.deps.now(), FRESH_SIGN_IN_WINDOW_MS)) return done("fresh", 403);
  const methodId = c.req.param("methodId");
  if (!isValidId(methodId)) return done("not_found", 404);
  const r = await removeMethod(c.env.DB, s.userId, methodId);
  if (r === "removed") return done("removed", 200);
  if (r === "disabled") return done("disabled", 409);
  return r === "last" ? done("last", 409) : form ? c.redirect("/account#sign-in-methods", 303) : apiError(c, 404, "not_found");
});

export const wellKnownRoutes = new Hono<AppEnv>();

/**
 * Seat public keys for tamma-brain. `tamma_brain_seat_pubkeys` is the exact
 * `TAMMA_BRAIN_SEAT_PUBKEYS` value (`kid:base64url,...`).
 */
wellKnownRoutes.get("/tamma-seat-keys.json", async (c) => {
  try {
    const ring = await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON);
    c.header("Cache-Control", "public, max-age=300");
    return c.json({
      issuer: c.env.SEAT_ISSUER || DEFAULT_ISSUER,
      audience: AUDIENCE,
      active_kid: ring.activeKid,
      keys: ring.publicKeys,
      tamma_brain_seat_pubkeys: ring.publicKeys.map((k) => `${k.kid}:${k.public_key_b64url}`).join(","),
    });
  } catch (e) {
    if (e instanceof SeatKeyConfigError) return c.json({ error: "issuer_unavailable" }, 503);
    throw e;
  }
});
