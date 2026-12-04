/**
 * Browser sessions: opaque 32-byte cookie token; D1 stores only
 * HMAC-SHA256(SESSION_SECRET, token), so a DB leak cannot mint cookies.
 * Per-session CSRF token is a synchronizer token (hidden form field or
 * `X-CSRF-Token` header), plus a same-origin `Origin` check.
 */
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Ctx, SessionUser } from "../context";
import { origin } from "../context";
import { isSeatTier } from "../env";
import { b64urlEncode, ctEqual, hmacSha256, randomToken } from "./crypto";
import type { Fields } from "./http";
import { isTestSeatUser } from "./test-seats";

export const SESSION_COOKIE = "__Host-tdw_session";
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const DEV_SESSION_SECRET = "dev-only-insecure-session-secret-change-me";

export function sessionSecret(c: Ctx): string {
  const s = c.env.SESSION_SECRET;
  if (s && s.length >= 32) return s;
  if (c.env.ENVIRONMENT === "production") throw new Error("SESSION_SECRET must be set (≥32 chars) in production");
  return DEV_SESSION_SECRET;
}

async function hashSessionToken(c: Ctx, token: string): Promise<string> {
  return b64urlEncode(await hmacSha256(sessionSecret(c), `session:${token}`));
}

export function secureCookieOptions(maxAgeSeconds: number) {
  return { httpOnly: true, secure: true, sameSite: "Lax" as const, path: "/", maxAge: maxAgeSeconds };
}

/**
 * Start a session. `freshAuthAt` is when the person proved they are present
 * (an email link, or a verified Google re-login); null for sign-ins that can
 * reuse an old provider login (GitHub, a Google sign-in without a recent
 * `auth_time`).
 */
export async function createSession(c: Ctx, userId: string, accountId: string, freshAuthAt: number | null = null): Promise<void> {
  // A test seat has no sign-in method: it can never hold a browser session.
  if (await isTestSeatUser(c.env.DB, userId)) throw new Error("test seats cannot sign in");
  const now = c.var.deps.now();
  const token = randomToken(32);
  const idHash = await hashSessionToken(c, token);
  // Signing in again (for example a fresh sign-in) replaces the old session.
  const previous = c.var.session;
  if (previous) await c.env.DB.prepare("DELETE FROM sessions WHERE id_hash = ?").bind(previous.idHash).run();
  await c.env.DB.prepare(
    "INSERT INTO sessions (id_hash, user_id, account_id, csrf_token, expires_at, created_at, fresh_auth_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(idHash, userId, accountId, randomToken(32), now + SESSION_TTL_MS, now, freshAuthAt)
    .run();
  setCookie(c, SESSION_COOKIE, token, secureCookieOptions(SESSION_TTL_MS / 1000));
}

interface SessionRow {
  id_hash: string;
  csrf_token: string;
  user_id: string;
  account_id: string;
  email: string;
  display_name: string | null;
  avatar_url: string | null;
  seat_tier: string;
  tamma_ai_enabled: number;
  stripe_customer_id: string | null;
  subscription_status: string | null;
  current_period_end: number | null;
  fresh_auth_at: number | null;
}

export async function loadSession(c: Ctx): Promise<SessionUser | null> {
  const token = getCookie(c, SESSION_COOKIE);
  if (!token || token.length !== 43) return null;
  const idHash = await hashSessionToken(c, token);
  const row = await c.env.DB.prepare(
    `SELECT s.id_hash, s.csrf_token, s.user_id, s.account_id, s.fresh_auth_at, u.email, u.display_name, u.avatar_url,
            a.seat_tier, a.tamma_ai_enabled, a.stripe_customer_id, a.subscription_status, a.current_period_end
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       JOIN accounts a ON a.id = s.account_id
      WHERE s.id_hash = ? AND s.expires_at > ?
        -- A person the sign-in service disabled has no session, even one made just before.
        AND NOT EXISTS (SELECT 1 FROM login_methods lm WHERE lm.user_id = s.user_id AND lm.disabled_at IS NOT NULL)
        AND NOT EXISTS (SELECT 1 FROM test_seats t WHERE t.user_id = s.user_id OR t.account_id = s.account_id)`,
  )
    .bind(idHash, c.var.deps.now())
    .first<SessionRow>();
  if (!row) return null;
  return {
    idHash: row.id_hash,
    csrfToken: row.csrf_token,
    userId: row.user_id,
    accountId: row.account_id,
    email: row.email,
    displayName: row.display_name,
    avatarUrl: row.avatar_url,
    seatTier: isSeatTier(row.seat_tier) ? row.seat_tier : "free",
    tammaAiEnabled: row.tamma_ai_enabled === 1,
    stripeCustomerId: row.stripe_customer_id,
    subscriptionStatus: row.subscription_status,
    currentPeriodEnd: row.current_period_end,
    freshAuthAt: row.fresh_auth_at,
  };
}

/** True if the person proved they are present within `windowMs` (a "fresh sign-in"). Session age alone never counts. */
export function isFreshSignIn(session: SessionUser, nowMs: number, windowMs: number): boolean {
  const at = session.freshAuthAt;
  return at !== null && nowMs - at <= windowMs && at <= nowMs;
}

export async function destroySession(c: Ctx, idHash: string): Promise<void> {
  await c.env.DB.prepare("DELETE FROM sessions WHERE id_hash = ?").bind(idHash).run();
  deleteCookie(c, SESSION_COOKIE, { path: "/", secure: true });
}

/**
 * CSRF gate for state-changing browser requests. Requires the session's
 * synchronizer token (header or form field) and, when the browser sends an
 * `Origin`, that it is our own origin.
 */
export function csrfOk(c: Ctx, session: SessionUser, fields: Fields | null): boolean {
  const o = c.req.header("origin");
  if (o !== undefined && o !== origin(c) && o !== new URL(c.req.url).origin) return false;
  const presented = c.req.header("x-csrf-token") ?? (typeof fields?.csrf_token === "string" ? fields.csrf_token : "");
  return presented.length > 0 && ctEqual(presented, session.csrfToken);
}
