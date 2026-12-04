/**
 * Standalone Tamma Desktop sign-in. Every method is a login method linked to
 * an account (src/lib/users.ts); accounts are never merged by email.
 *
 * - An OpenID Connect sign-in service (OpenAuth issuer, e.g. the Al Ummah
 *   auth service) as a public client: authorization code + PKCE S256.
 * - GitHub OAuth (PKCE), Google OIDC (PKCE) and email magic links.
 * - `POST /auth/:provider/link`: the signed-in person links another method.
 */
import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { AppEnv, Ctx } from "../context";
import { origin } from "../context";
import { b64urlEncode, ctEqual, randomToken, sha256, sha256B64url, utf8 } from "../lib/crypto";
import { FRESH_SIGN_IN_WINDOW_MS } from "../lib/action-levels";
import { senderFromEnv } from "../lib/email";
import { googleFreshAuthAt } from "../lib/google-id-token";
import { isFormRequest, readFields, str } from "../lib/http";
import { createSession, csrfOk, destroySession, secureCookieOptions } from "../lib/session";
import { oidcConfig, oidcProfile } from "../lib/oidc";
import { OidcTokenError } from "../lib/oidc-jwt";
import {
  EMAIL_ISSUER,
  GITHUB_ISSUER,
  GOOGLE_ISSUER,
  linkMethod,
  signInWithMethod,
  type LinkResult,
  type MethodKind,
  type SignInResult,
} from "../lib/users";
import { isOpaqueToken, normalizeEmail, safeRedirect } from "../lib/validate";
import type { MessageKey } from "../views/i18n";
import { ErrorPage } from "../views/pages";
import { pageProps, renderPage } from "../views/render";

export const OAUTH_STATE_COOKIE = "__Host-tdw_oauth_state";
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
export const MAGIC_LINK_TTL_MS = 15 * 60 * 1000;
const MAGIC_LINK_MAX_PER_WINDOW = 5;
const USER_AGENT = "tamma-desktop-web";

type Provider = "github" | "google" | "oidc";

interface ProviderProfile {
  providerUserId: string;
  /** Only an email the provider marks verified. */
  email: string | null;
  displayName: string | null;
  avatarUrl: string | null;
  /** When the person actively signed in, if the provider proves it was recent (Google `auth_time`); else null. */
  freshAuthAt: number | null;
}

class OAuthError extends Error {
  constructor(readonly messageKey: MessageKey) {
    super(messageKey);
  }
}

function errorPage(c: Ctx, key: MessageKey, status: 400 | 403 | 503 = 400) {
  return renderPage(c, ErrorPage({ ...pageProps(c), message: key }), status);
}

function providerCreds(c: Ctx, p: "github" | "google"): { id: string; secret: string } | null {
  const id = p === "github" ? c.env.GITHUB_CLIENT_ID : c.env.GOOGLE_CLIENT_ID;
  const secret = p === "github" ? c.env.GITHUB_CLIENT_SECRET : c.env.GOOGLE_CLIENT_SECRET;
  return id && secret ? { id, secret } : null;
}

function callbackUrl(c: Ctx, p: Provider): string {
  return `${origin(c)}/auth/${p}/callback`;
}

async function pkceChallenge(verifier: string): Promise<string> {
  return b64urlEncode(await sha256(utf8(verifier)));
}

// --- provider-specific exchange --------------------------------------------

async function githubProfile(c: Ctx, code: string, verifier: string): Promise<ProviderProfile> {
  const creds = providerCreds(c, "github")!;
  const f = c.var.deps.fetch;
  const tokenRes = await f("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded", "User-Agent": USER_AGENT },
    body: new URLSearchParams({
      client_id: creds.id,
      client_secret: creds.secret,
      code,
      redirect_uri: callbackUrl(c, "github"),
      code_verifier: verifier,
    }),
  });
  const tok = (await tokenRes.json().catch(() => ({}))) as { access_token?: string };
  if (!tokenRes.ok || typeof tok.access_token !== "string") throw new OAuthError("error.oauth");
  const headers = {
    Authorization: `Bearer ${tok.access_token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": USER_AGENT,
  };
  const [userRes, emailsRes] = await Promise.all([
    f("https://api.github.com/user", { headers }),
    f("https://api.github.com/user/emails", { headers }),
  ]);
  if (!userRes.ok || !emailsRes.ok) throw new OAuthError("error.oauth");
  const user = (await userRes.json()) as { id?: number; login?: string; name?: string | null; avatar_url?: string };
  const emails = (await emailsRes.json()) as Array<{ email?: string; primary?: boolean; verified?: boolean }>;
  if (typeof user.id !== "number" || !Array.isArray(emails)) throw new OAuthError("error.oauth");
  // Only an email GitHub marks verified counts, and only to start a new account.
  const primary = emails.find((e) => e.primary && e.verified === true) ?? emails.find((e) => e.verified === true);
  const email = normalizeEmail(primary?.email);
  return {
    providerUserId: String(user.id),
    email,
    displayName: (user.name || user.login || null)?.slice(0, 120) ?? null,
    avatarUrl: safeHttpsUrl(user.avatar_url),
    // GitHub can't be asked to re-check the person, so it is never a fresh sign-in.
    freshAuthAt: null,
  };
}

async function googleProfile(c: Ctx, code: string, verifier: string): Promise<ProviderProfile> {
  const creds = providerCreds(c, "google")!;
  const f = c.var.deps.fetch;
  const tokenRes = await f("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: creds.id,
      client_secret: creds.secret,
      code,
      redirect_uri: callbackUrl(c, "google"),
      code_verifier: verifier,
    }),
  });
  const tok = (await tokenRes.json().catch(() => ({}))) as { access_token?: string; id_token?: unknown };
  if (!tokenRes.ok || typeof tok.access_token !== "string") throw new OAuthError("error.oauth");
  const infoRes = await f("https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: `Bearer ${tok.access_token}`, Accept: "application/json" },
  });
  if (!infoRes.ok) throw new OAuthError("error.oauth");
  const info = (await infoRes.json()) as {
    sub?: string;
    email?: string;
    email_verified?: boolean | string;
    name?: string;
    picture?: string;
  };
  if (typeof info.sub !== "string" || info.sub.length === 0 || info.sub.length > 255) throw new OAuthError("error.oauth");
  const verified = info.email_verified === true || info.email_verified === "true";
  const email = verified ? normalizeEmail(info.email) : null;
  return {
    providerUserId: info.sub,
    email,
    displayName: info.name?.slice(0, 120) ?? null,
    avatarUrl: safeHttpsUrl(info.picture),
    freshAuthAt: await googleFreshAuthAt({
      idToken: tok.id_token,
      clientId: creds.id,
      sub: info.sub,
      nowMs: c.var.deps.now(),
      windowMs: FRESH_SIGN_IN_WINDOW_MS,
      fetch: f,
    }),
  };
}

function safeHttpsUrl(u: unknown): string | null {
  if (typeof u !== "string" || u.length > 2048) return null;
  try {
    const url = new URL(u);
    return url.protocol === "https:" ? url.toString() : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------

export const authRoutes = new Hono<AppEnv>();

const PROVIDERS = ["github", "google", "oidc"] as const;

function providerConfigured(c: Ctx, p: Provider): boolean {
  return p === "oidc" ? oidcConfig(c.env) !== null : providerCreds(c, p) !== null;
}

function methodOf(c: Ctx, p: Provider, profile: ProviderProfile): { kind: MethodKind; issuer: string } {
  if (p === "github") return { kind: "github", issuer: GITHUB_ISSUER };
  if (p === "google") return { kind: "google", issuer: GOOGLE_ISSUER };
  return { kind: "oidc", issuer: oidcConfig(c.env)!.issuer };
}

/** Store a single-use state (and, for linking, who is linking) and redirect to the provider. */
async function beginOAuth(c: Ctx, provider: Provider, redirectTo: string, opts: { reauth: boolean; linkUserId: string | null }) {
  const now = c.var.deps.now();
  const state = randomToken(32);
  const verifier = randomToken(48);
  await c.env.DB.prepare("DELETE FROM oauth_states WHERE expires_at <= ?").bind(now).run();
  await c.env.DB.prepare(
    "INSERT INTO oauth_states (state_hash, provider, code_verifier, redirect_to, link_user_id, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
  )
    .bind(await sha256B64url(state), provider, verifier, redirectTo, opts.linkUserId, now + OAUTH_STATE_TTL_MS)
    .run();
  setCookie(c, OAUTH_STATE_COOKIE, state, secureCookieOptions(OAUTH_STATE_TTL_MS / 1000));

  const challenge = await pkceChallenge(verifier);
  let url: string;
  if (provider === "oidc") {
    const cfg = oidcConfig(c.env)!;
    const params = new URLSearchParams({
      client_id: cfg.clientId,
      redirect_uri: callbackUrl(c, provider),
      response_type: "code",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
      // A fresh sign-in (`reauth=1`) skips the service's single sign-on and
      // asks the person to sign in again; `auth_time` then proves it.
      ...(opts.reauth ? { prompt: "login", max_age: "0" } : {}),
    });
    url = `${cfg.issuer}/authorize?${params.toString()}`;
  } else {
    const creds = providerCreds(c, provider)!;
    const params =
      provider === "github"
        ? new URLSearchParams({
            client_id: creds.id,
            redirect_uri: callbackUrl(c, provider),
            scope: "read:user user:email",
            state,
            code_challenge: challenge,
            code_challenge_method: "S256",
            allow_signup: "true",
          })
        : new URLSearchParams({
            client_id: creds.id,
            redirect_uri: callbackUrl(c, provider),
            response_type: "code",
            scope: "openid email profile",
            state,
            code_challenge: challenge,
            code_challenge_method: "S256",
            // A fresh sign-in (`reauth=1`) makes Google ask for the password again.
            ...(opts.reauth ? { prompt: "login", max_age: "0" } : { prompt: "select_account" }),
          });
    const base =
      provider === "github" ? "https://github.com/login/oauth/authorize" : "https://accounts.google.com/o/oauth2/v2/auth";
    url = `${base}?${params.toString()}`;
  }
  c.header("Cache-Control", "no-store");
  return c.redirect(url, 302);
}

const LINK_NOTICE: Record<LinkResult, string> = {
  linked: "linked",
  already_linked: "already",
  taken: "taken",
  kind_limit: "limit",
};

function signInRefused(c: Ctx, r: Extract<SignInResult, { ok: false }>) {
  return r.reason === "email_in_use" ? errorPage(c, "error.emailInUse", 403) : errorPage(c, "error.unverified", 400);
}

for (const provider of PROVIDERS) {
  authRoutes.get(`/${provider}/start`, async (c) => {
    if (!providerConfigured(c, provider)) return errorPage(c, "error.unconfigured", 503);
    const redirectTo = safeRedirect(c.req.query("redirect_to") ?? c.req.query("next"));
    return beginOAuth(c, provider, redirectTo, { reauth: c.req.query("reauth") === "1", linkUserId: null });
  });

  // Link another method to the signed-in account. A POST with the CSRF token,
  // so no other site can start it; the callback checks the same person is
  // still signed in.
  authRoutes.post(`/${provider}/link`, async (c) => {
    const session = c.var.session;
    if (!session) return c.redirect("/login?next=%2Faccount", 303);
    const fields = await readFields(c);
    if (!csrfOk(c, session, fields)) return errorPage(c, "error.state", 403);
    if (!providerConfigured(c, provider)) return errorPage(c, "error.unconfigured", 503);
    return beginOAuth(c, provider, "/account", { reauth: false, linkUserId: session.userId });
  });

  authRoutes.get(`/${provider}/callback`, async (c) => {
    if (!providerConfigured(c, provider)) return errorPage(c, "error.unconfigured", 503);
    const state = c.req.query("state") ?? "";
    const code = c.req.query("code") ?? "";
    const cookieState = getCookie(c, OAUTH_STATE_COOKIE) ?? "";
    deleteCookie(c, OAUTH_STATE_COOKIE, { path: "/", secure: true });
    // 1. The state must match the browser-bound cookie (login-CSRF defence).
    if (!isOpaqueToken(state) || !isOpaqueToken(cookieState) || !ctEqual(state, cookieState)) {
      return errorPage(c, "error.state");
    }
    // 2. ...and be an unexpired, single-use server-side record for this provider.
    const row = await c.env.DB.prepare(
      "DELETE FROM oauth_states WHERE state_hash = ? AND provider = ? AND expires_at > ? RETURNING code_verifier, redirect_to, link_user_id",
    )
      .bind(await sha256B64url(state), provider, c.var.deps.now())
      .first<{ code_verifier: string; redirect_to: string | null; link_user_id: string | null }>();
    if (!row) return errorPage(c, "error.state");
    if (code.length === 0 || code.length > 2048 || c.req.query("error")) return errorPage(c, "error.oauth");
    // 3. Linking: the person who started it must still be signed in here.
    const session = c.var.session;
    if (row.link_user_id !== null && (!session || session.userId !== row.link_user_id)) {
      return errorPage(c, "error.linkSession", 403);
    }

    let profile: ProviderProfile;
    try {
      profile =
        provider === "github"
          ? await githubProfile(c, code, row.code_verifier)
          : provider === "google"
            ? await googleProfile(c, code, row.code_verifier)
            : await oidcProfile(c, code, row.code_verifier, callbackUrl(c, provider));
    } catch (e) {
      if (e instanceof OAuthError) return errorPage(c, e.messageKey);
      // Closed codes only: never a token, email or provider message.
      console.error(`oauth ${provider} exchange failed${e instanceof OidcTokenError ? `: ${e.code}` : ""}`);
      return errorPage(c, "error.oauth");
    }
    const now = c.var.deps.now();
    const method = {
      ...methodOf(c, provider, profile),
      subject: profile.providerUserId,
      email: profile.email,
      displayName: profile.displayName,
      avatarUrl: profile.avatarUrl,
    };

    if (row.link_user_id !== null) {
      const result = await linkMethod(c.env.DB, row.link_user_id, method, now);
      return c.redirect(`/account?methods=${LINK_NOTICE[result]}#sign-in-methods`, 302);
    }
    const result = await signInWithMethod(c.env.DB, method, now);
    if (!result.ok) return signInRefused(c, result);
    await createSession(c, result.userId, result.accountId, profile.freshAuthAt);
    return c.redirect(safeRedirect(row.redirect_to), 302);
  });
}

// --- magic link -------------------------------------------------------------

authRoutes.post("/magic-link/start", async (c) => {
  const form = isFormRequest(c);
  const fields = await readFields(c);
  // A fresh sign-in (`reauth=1`) by email always goes to the signed-in
  // person's own address, whatever was typed.
  const reauth = str(fields?.reauth) === "1" && c.var.session !== null;
  if (reauth && !csrfOk(c, c.var.session!, fields)) return form ? errorPage(c, "error.state", 403) : c.json({ error: "csrf" }, 403);
  const email = reauth ? c.var.session!.email : normalizeEmail(fields?.email);
  if (!fields || !email) {
    return form ? c.redirect("/login?error=email", 303) : c.json({ error: "invalid_email" }, 400);
  }
  const deps = c.var.deps;
  const sender = deps.emailSender ?? senderFromEnv(c.env, deps.fetch);
  if (!sender) return form ? errorPage(c, "error.unconfigured", 503) : c.json({ error: "email_unavailable" }, 503);

  const now = deps.now();
  const redirectTo = safeRedirect(str(fields.redirect_to));
  const recent = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM magic_links WHERE email = ? AND created_at > ?")
    .bind(email, now - MAGIC_LINK_TTL_MS)
    .first<{ n: number }>();
  // Same response whether throttled, new or existing — no account enumeration.
  if ((recent?.n ?? 0) < MAGIC_LINK_MAX_PER_WINDOW) {
    const token = randomToken(32);
    await c.env.DB.prepare(
      "INSERT INTO magic_links (token_hash, email, redirect_to, expires_at, consumed_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
    )
      .bind(await sha256B64url(token), email, redirectTo, now + MAGIC_LINK_TTL_MS, now)
      .run();
    const link = `${origin(c)}/auth/magic-link/verify?token=${encodeURIComponent(token)}`;
    try {
      await sender.sendMagicLink({ to: email, link, locale: c.var.locale });
    } catch {
      console.error("magic link delivery failed");
      return form ? errorPage(c, "error.oauth", 503) : c.json({ error: "email_delivery_failed" }, 503);
    }
  }
  return form
    ? c.redirect(`/login?sent=1${reauth ? "&reauth=1" : ""}&next=${encodeURIComponent(redirectTo)}`, 303)
    : c.json({ ok: true });
});

authRoutes.get("/magic-link/verify", async (c) => {
  const token = c.req.query("token") ?? "";
  if (!isOpaqueToken(token, 43, 43)) return errorPage(c, "error.magic");
  const now = c.var.deps.now();
  // Atomic single-use consume.
  const row = await c.env.DB.prepare(
    `UPDATE magic_links SET consumed_at = ?
      WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?
      RETURNING email, redirect_to, created_at`,
  )
    .bind(now, await sha256B64url(token), now)
    .first<{ email: string; redirect_to: string | null; created_at: number }>();
  if (!row) return errorPage(c, "error.magic");
  // Using a single-use link from the inbox proves the person is present: a fresh sign-in,
  // dated from when the link was sent so an old unused link can't stretch the window.
  const freshAt = Math.min(row.created_at, now);
  const session = c.var.session;
  if (session && session.email === row.email) {
    // A fresh sign-in by the signed-in person, to their own account's verified address.
    await createSession(c, session.userId, session.accountId, freshAt);
    return c.redirect(safeRedirect(row.redirect_to), 302);
  }
  const result = await signInWithMethod(
    c.env.DB,
    { kind: "email", issuer: EMAIL_ISSUER, subject: row.email, email: row.email },
    now,
  );
  if (!result.ok) return signInRefused(c, result);
  await createSession(c, result.userId, result.accountId, freshAt);
  return c.redirect(safeRedirect(row.redirect_to), 302);
});

// --- logout -----------------------------------------------------------------

authRoutes.post("/logout", async (c) => {
  const form = isFormRequest(c);
  const session = c.var.session;
  if (!session) return form ? c.redirect("/", 303) : c.json({ ok: true });
  const fields = await readFields(c);
  if (!csrfOk(c, session, fields)) return form ? errorPage(c, "error.state", 403) : c.json({ error: "csrf" }, 403);
  await destroySession(c, session.idHash);
  return form ? c.redirect("/", 303) : c.json({ ok: true });
});
