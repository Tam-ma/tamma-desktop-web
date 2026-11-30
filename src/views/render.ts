import type { Ctx } from "../context";
import { isAdminSession } from "../lib/admin";
import { isBetaOn } from "../lib/beta";
import type { PageProps } from "./layout";

export const DEFAULT_SAAS_URL = "https://tamma.dev/#notify";

export function pageProps(c: Ctx): PageProps {
  return {
    locale: c.var.locale,
    theme: c.var.theme,
    session: c.var.session,
    isAdmin: isAdminSession(c.env, c.var.session),
    path: new URL(c.req.url).pathname,
    fullPath: new URL(c.req.url).pathname + new URL(c.req.url).search,
    saasUrl: c.env.TAMMA_SAAS_URL || DEFAULT_SAAS_URL,
    betaOn: isBetaOn(c.env),
    billingEnabled: Boolean(c.env.STRIPE_SECRET_KEY && c.env.STRIPE_PRICE_PRO),
  };
}

/** Render an SSR page. Hono JSX escapes every interpolated value. */
export function renderPage(c: Ctx, node: unknown, status: 200 | 400 | 403 | 404 | 500 | 503 = 200) {
  c.header("Cache-Control", "no-store");
  return c.html(`<!doctype html>${String(node)}`, status);
}
