import { Hono } from "hono";
import { deleteCookie } from "hono/cookie";
import type { AppEnv } from "../context";
import { buildAccountExport, deleteAccount } from "../lib/erasure";
import { apiError, isFormRequest, readFields, str } from "../lib/http";
import { AUDIENCE, DEFAULT_ISSUER, getKeyring, SeatKeyConfigError } from "../lib/seat";
import { csrfOk, SESSION_COOKIE } from "../lib/session";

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
  return c.json({
    user: { id: s.userId, email: s.email, display_name: s.displayName, avatar_url: s.avatarUrl },
    account: {
      id: s.accountId,
      seat_tier: s.seatTier,
      tamma_ai_enabled: s.tammaAiEnabled && s.seatTier !== "free",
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
