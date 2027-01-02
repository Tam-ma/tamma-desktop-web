import type { Child } from "hono/jsx";
import type { SessionUser } from "../context";
import { safeRedirect } from "../lib/validate";
import { dir, t, type Locale } from "./i18n";

export interface PageProps {
  locale: Locale;
  theme: "light" | "dark" | "system";
  session: SessionUser | null;
  isAdmin?: boolean;
  path: string;
  fullPath: string;
  saasUrl: string;
  /** True only when Stripe keys and a price are configured. */
  billingEnabled?: boolean;
  /** Beta program running: signed-in accounts get Tamma AI at no cost. */
  betaOn?: boolean;
}

function langHref(path: string, locale: Locale): string {
  const next = locale === "ar" ? "en" : "ar";
  const u = new URL(safeRedirect(path, "/"), "https://x.invalid");
  u.searchParams.set("lang", next);
  return u.pathname + u.search;
}

export function Layout(props: PageProps & { title: string; children: Child }) {
  const { locale, theme, session, path } = props;
  const tr = (k: Parameters<typeof t>[1]) => t(locale, k);
  return (
    <html lang={locale} dir={dir(locale)} data-theme={theme}>
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="light dark" />
        <title>{`${props.title} · ${tr("brand")}`}</title>
        <link rel="icon" href="/favicon.ico" sizes="48x48" />
        <link rel="icon" href="/favicon-32x32.png" sizes="32x32" type="image/png" />
        <link rel="icon" href="/favicon-16x16.png" sizes="16x16" type="image/png" />
        <link rel="apple-touch-icon" href="/apple-touch-icon.png" />
        <link rel="stylesheet" href="/styles.css" />
        <script src="/app.js" defer></script>
      </head>
      <body>
        <a class="skip" href="#main">
          {tr("brand")}
        </a>
        <header class="topbar">
          <a class="brand" href="/">
            <span class="brand-mark" aria-hidden="true"></span>
            {tr("brand")}
          </a>
          <nav class="nav" aria-label="Primary">
            <a href="/pricing" aria-current={path === "/pricing" ? "page" : undefined}>
              {tr("nav.pricing")}
            </a>
            {session ? (
              <a href="/account" aria-current={path === "/account" ? "page" : undefined}>
                {tr("nav.account")}
              </a>
            ) : (
              <a href="/login" aria-current={path === "/login" ? "page" : undefined}>
                {tr("nav.login")}
              </a>
            )}
            {props.isAdmin ? (
              <a href="/admin" aria-current={path === "/admin" ? "page" : undefined}>
                {tr("nav.admin")}
              </a>
            ) : null}
            <a class="chip" href={langHref(props.fullPath, locale)} hreflang={locale === "ar" ? "en" : "ar"} aria-label={tr("toggle.lang.label")} data-lang-toggle>
              {tr("toggle.lang")}
            </a>
            <button class="chip icon" type="button" data-theme-toggle aria-label={tr("toggle.theme")}>
              <span aria-hidden="true">◐</span>
            </button>
            {session ? (
              <form method="post" action="/auth/logout" class="inline">
                <input type="hidden" name="csrf_token" value={session.csrfToken} />
                <button class="link" type="submit">
                  {tr("nav.logout")}
                </button>
              </form>
            ) : null}
          </nav>
        </header>
        <main id="main" class="container">
          {props.children}
        </main>
        <footer class="footer container">
          <p>{tr("footer.separate")}</p>
          <p>
            <a href={props.saasUrl} rel="noopener noreferrer">
              {tr("footer.saas")} ↗
            </a>
          </p>
          <p>
            <a href="https://tamma.dev/privacy">{tr("footer.privacy")}</a> · <a href="https://tamma.dev/terms">{tr("footer.terms")}</a>
          </p>
        </footer>
      </body>
    </html>
  );
}
