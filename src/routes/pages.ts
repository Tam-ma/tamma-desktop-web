import { Hono } from "hono";
import type { AppEnv } from "../context";
import { loadDoc } from "../lib/action-levels";
import { FRESH_SIGN_IN_WINDOW_MS } from "../lib/action-levels";
import { senderFromEnv } from "../lib/email";
import { oidcConfig } from "../lib/oidc";
import { isFreshSignIn } from "../lib/session";
import { listMethods } from "../lib/users";
import type { ActionLevelsNotice } from "../views/action-levels";
import { normalizeUserCode, safeRedirect } from "../lib/validate";
import { AccountPage, DevicePage, HomePage, LoginPage, PricingPage, type DeviceRow, type MethodsNotice } from "../views/pages";
import { pageProps, renderPage } from "../views/render";

export const DEFAULT_DOWNLOAD_BASE = "https://github.com/Tam-ma/tamma-desktop/releases/latest";

const PLATFORM_ASSETS = new Map<string, string>([
  ["macos-arm64", "TammaDesktop-macos-arm64.dmg"],
  ["macos-x64", "TammaDesktop-macos-x64.dmg"],
  ["windows-x64", "TammaDesktop-windows-x64-setup.exe"],
  ["linux-x64", "TammaDesktop-linux-x64.AppImage"],
]);

function trimTrailingSlashes(raw: string): string {
  let out = raw;
  while (out.endsWith("/")) out = out.slice(0, -1);
  return out;
}

export const pageRoutes = new Hono<AppEnv>();

pageRoutes.get("/", (c) =>
  renderPage(c, HomePage({ ...pageProps(c), downloadBase: "/download", deleted: c.req.query("deleted") === "1" })),
);

pageRoutes.get("/download", (c) => {
  const base = trimTrailingSlashes(c.env.DOWNLOAD_BASE_URL || DEFAULT_DOWNLOAD_BASE);
  const platform = c.req.query("platform") ?? "";
  const asset = PLATFORM_ASSETS.get(platform);
  return c.redirect(asset ? `${base}/download/${asset}` : base, 302);
});

pageRoutes.get("/pricing", (c) => renderPage(c, PricingPage(pageProps(c))));

pageRoutes.get("/login", async (c) => {
  const next = safeRedirect(c.req.query("next"));
  // `reauth=1`: a signed-in person is asked to sign in again (fresh sign-in).
  const reauth = c.req.query("reauth") === "1";
  if (c.var.session && !reauth) return c.redirect(next, 302);
  // A fresh sign-in must reach the same account, so the sign-in service is
  // offered for it only when it is one of this account's methods.
  const issuer = oidcConfig(c.env)?.issuer ?? null;
  const oidcOnAccount =
    reauth && c.var.session && issuer
      ? (await listMethods(c.env.DB, c.var.session.userId)).some((m) => m.kind === "oidc" && m.issuer === issuer)
      : false;
  return renderPage(
    c,
    LoginPage({
      ...pageProps(c),
      next,
      reauth: reauth && c.var.session !== null,
      ...(reauth && c.var.session ? { reauthEmail: c.var.session.email } : {}),
      sent: c.req.query("sent") === "1",
      github: Boolean(c.env.GITHUB_CLIENT_ID && c.env.GITHUB_CLIENT_SECRET),
      google: Boolean(c.env.GOOGLE_CLIENT_ID && c.env.GOOGLE_CLIENT_SECRET),
      email: Boolean(c.var.deps.emailSender || senderFromEnv(c.env, c.var.deps.fetch)),
      oidc: oidcConfig(c.env)?.displayName ?? null,
      // `prompt=login` makes the service ask again, and `auth_time` proves it.
      oidcFresh: oidcOnAccount,
    }),
  );
});

pageRoutes.get("/device", async (c) => {
  const rawCode = c.req.query("code");
  const code = rawCode ? normalizeUserCode(rawCode) : null;
  if (!c.var.session) {
    const next = code ? `/device?code=${encodeURIComponent(code)}` : "/device";
    return c.redirect(`/login?next=${encodeURIComponent(next)}`, 302);
  }
  const result = c.req.query("result");
  let request = null;
  if (code) {
    const row = await c.env.DB.prepare(
      `SELECT user_code, label, device_id, key_thumbprint FROM device_auth_requests
        WHERE user_code = ? AND status = 'pending' AND expires_at > ?`,
    )
      .bind(code, c.var.deps.now())
      .first<{ user_code: string; label: string | null; device_id: string; key_thumbprint: string }>();
    if (row) request = { userCode: row.user_code, label: row.label, deviceId: row.device_id, keyThumbprint: row.key_thumbprint };
  }
  return renderPage(
    c,
    DevicePage({
      ...pageProps(c),
      code: code ?? null,
      request,
      result: result === "approved" || result === "denied" ? result : null,
      notFound: (rawCode !== undefined && !request) || c.req.query("error") === "notfound",
    }),
  );
});

pageRoutes.get("/account", async (c) => {
  const s = c.var.session;
  if (!s) return c.redirect("/login?next=%2Faccount", 302);
  const { results } = await c.env.DB.prepare(
    `SELECT device_id, label, last_seen_at, created_at FROM desktop_devices
      WHERE account_id = ? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 100`,
  )
    .bind(s.accountId)
    .all<DeviceRow>();
  const methodsQ = c.req.query("methods");
  const methodsNotice: MethodsNotice =
    methodsQ === "linked" || methodsQ === "already" || methodsQ === "taken" || methodsQ === "limit" || methodsQ === "removed" || methodsQ === "last" || methodsQ === "disabled" || methodsQ === "fresh"
      ? methodsQ
      : null;
  const al = c.req.query("al");
  const notice: ActionLevelsNotice =
    al === "saved" || al === "stale" || al === "locked" || al === "invalid" || al === "unchanged" ? al : null;
  return renderPage(
    c,
    AccountPage({
      ...pageProps(c),
      devices: results,
      deleteError: c.req.query("err") === "delete_confirm",
      actionLevels: await loadDoc(c.env.DB, s.accountId),
      actionLevelsNotice: notice,
      signInMethods: {
        methods: await listMethods(c.env.DB, s.userId),
        notice: methodsNotice,
        connect: {
          github: Boolean(c.env.GITHUB_CLIENT_ID && c.env.GITHUB_CLIENT_SECRET),
          google: Boolean(c.env.GOOGLE_CLIENT_ID && c.env.GOOGLE_CLIENT_SECRET),
          oidc: oidcConfig(c.env)?.displayName ?? null,
          oidcIssuer: oidcConfig(c.env)?.issuer ?? null,
        },
        canRemove: isFreshSignIn(s, c.var.deps.now(), FRESH_SIGN_IN_WINDOW_MS),
      },
    }),
  );
});
