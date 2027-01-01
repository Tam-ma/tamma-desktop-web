import { Hono } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import type { AppEnv, Deps } from "./context";
import type { Env } from "./env";
import { processErasureJobs } from "./lib/erasure";
import { oidcConfig } from "./lib/oidc";
import { loadSession } from "./lib/session";
import { actionLevelApiRoutes, actionLevelPageRoutes } from "./routes/action-levels";
import { adminApiRoutes, adminPageRoutes } from "./routes/admin";
import { meRoutes, wellKnownRoutes } from "./routes/api";
import { authRoutes } from "./routes/auth";
import { billingRoutes } from "./routes/billing";
import { deviceRoutes } from "./routes/device";
import { oidcEventRoutes } from "./routes/oidc-events";
import { oidcDesktopRoutes } from "./routes/oidc-desktop";
import { pageRoutes } from "./routes/pages";
import { testSeatAdminRoutes, testSeatDeviceRoutes } from "./routes/test-seats";
import { videoRoutes } from "./routes/video";
import { pickLocale } from "./views/i18n";
import { ErrorPage } from "./views/pages";
import { pageProps, renderPage } from "./views/render";

/**
 * Browsers apply `form-action` to the redirect after a form post: billing
 * forms go on to Stripe, and "Connect" (link a sign-in method) forms go on to
 * GitHub, Google or the configured sign-in service.
 */
export function contentSecurityPolicy(env: Env): string {
  const formTargets = [
    "'self'",
    "https://checkout.stripe.com",
    "https://billing.stripe.com",
    "https://github.com",
    "https://accounts.google.com",
  ];
  const oidc = oidcConfig(env);
  if (oidc) formTargets.push(new URL(oidc.issuer).origin);
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: https:",
    "media-src 'self'",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    `form-action ${formTargets.join(" ")}`,
  ].join("; ");
}

export function createApp(overrides: Partial<Deps> = {}) {
  const deps: Deps = {
    fetch: overrides.fetch ?? ((input, init) => fetch(input, init)),
    now: overrides.now ?? (() => Date.now()),
    ...(overrides.emailSender ? { emailSender: overrides.emailSender } : {}),
  };

  const app = new Hono<AppEnv>();

  app.use("*", async (c, next) => {
    c.set("deps", deps);
    const queryLang = c.req.query("lang");
    const locale = pickLocale(queryLang, getCookie(c, "tdw_lang"), c.req.header("accept-language"));
    if (queryLang === "en" || queryLang === "ar") {
      setCookie(c, "tdw_lang", queryLang, { path: "/", sameSite: "Lax", secure: true, maxAge: 365 * 24 * 3600 });
    }
    c.set("locale", locale);
    const theme = getCookie(c, "tdw_theme");
    c.set("theme", theme === "light" || theme === "dark" ? theme : "system");
    c.set("session", await loadSession(c));
    await next();
    c.header("Content-Security-Policy", contentSecurityPolicy(c.env));
    c.header("X-Content-Type-Options", "nosniff");
    // A route may ask for a stricter policy (the enrollment-code page asks for `no-referrer`).
    if (!c.res.headers.has("Referrer-Policy")) c.header("Referrer-Policy", "strict-origin-when-cross-origin");
    c.header("X-Frame-Options", "DENY");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  });

  app.get("/healthz", (c) => c.json({ ok: true }));
  app.route("/.well-known", wellKnownRoutes);
  app.route("/auth/oidc", oidcEventRoutes);
  app.route("/auth", authRoutes);
  app.route("/api/v1", meRoutes);
  app.route("/api/v1", deviceRoutes);
  app.route("/api/v1", oidcDesktopRoutes);
  app.route("/api/v1", actionLevelApiRoutes);
  app.route("/api/v1/billing", billingRoutes);
  app.route("/api/v1/admin/test-seats", testSeatAdminRoutes);
  app.route("/api/v1/admin", adminApiRoutes);
  app.route("/api/v1/test-seats", testSeatDeviceRoutes);
  app.route("/video", videoRoutes);
  app.route("/", adminPageRoutes);
  app.route("/", actionLevelPageRoutes);
  app.route("/", pageRoutes);

  app.notFound((c) => {
    if (c.req.path.startsWith("/api/")) return c.json({ error: "not_found" }, 404);
    return renderPage(c, ErrorPage({ ...pageProps(c), message: "error.notfound" }), 404);
  });

  app.onError((err, c) => {
    // Never echo internals; never log request bodies, cookies or tokens.
    console.error(`unhandled error on ${c.req.method} ${c.req.path}: ${err.name}`);
    if (c.req.path.startsWith("/api/")) return c.json({ error: "internal_error" }, 500);
    return c.text("Internal error", 500);
  });

  return app;
}

/** Hourly housekeeping: drop expired single-use rows. */
export async function cleanupExpired(env: Env, now = Date.now()): Promise<void> {
  const day = 24 * 60 * 60 * 1000;
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
    env.DB.prepare("DELETE FROM magic_links WHERE expires_at <= ?").bind(now - day),
    env.DB.prepare("DELETE FROM oauth_states WHERE expires_at <= ?").bind(now),
    env.DB.prepare("DELETE FROM device_auth_requests WHERE expires_at <= ?").bind(now - day),
    env.DB.prepare("DELETE FROM action_level_confirmations WHERE expires_at <= ?").bind(now - day),
    env.DB.prepare("DELETE FROM device_proof_jtis WHERE expires_at <= ?").bind(now),
    env.DB.prepare("DELETE FROM test_seat_enrollment_codes WHERE expires_at <= ?").bind(now - day),
  ]);
}

const app = createApp();

export default {
  fetch: app.fetch,
  async scheduled(_controller: unknown, env: Env, ctx: { waitUntil(p: Promise<unknown>): void }) {
    ctx.waitUntil(cleanupExpired(env));
    ctx.waitUntil(processErasureJobs(env, (input, init) => fetch(input, init), Date.now()));
  },
};
