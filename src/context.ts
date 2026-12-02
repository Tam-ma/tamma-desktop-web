import type { Context } from "hono";
import type { Env, SeatTier } from "./env";
import type { EmailSender } from "./lib/email";
import type { Locale } from "./views/i18n";

export interface Deps {
  /** Outbound HTTP (OAuth providers, Stripe, Resend, tamma-brain). Injectable for tests. */
  fetch: typeof fetch;
  /** Clock in ms. Injectable for tests. */
  now: () => number;
  /** Overrides the env-selected email sender (tests). */
  emailSender?: EmailSender;
}

export interface SessionUser {
  idHash: string;
  csrfToken: string;
  userId: string;
  accountId: string;
  email: string;
  displayName: string | null;
  avatarUrl: string | null;
  seatTier: SeatTier;
  tammaAiEnabled: boolean;
  stripeCustomerId: string | null;
  subscriptionStatus: string | null;
  currentPeriodEnd: number | null;
  /** When the person last proved they are present (email link or verified Google re-login), ms; null if never in this session. */
  freshAuthAt: number | null;
}

export type AppEnv = {
  Bindings: Env;
  Variables: {
    deps: Deps;
    session: SessionUser | null;
    locale: Locale;
    theme: "light" | "dark" | "system";
  };
};

export type Ctx = Context<AppEnv>;

export function origin(c: Ctx): string {
  const configured = c.env.PUBLIC_ORIGIN;
  if (configured) return configured.endsWith("/") ? configured.slice(0, -1) : configured;
  return new URL(c.req.url).origin;
}

export function waitUntil(c: Ctx, p: Promise<unknown>): Promise<unknown> {
  try {
    c.executionCtx.waitUntil(p);
    return Promise.resolve();
  } catch {
    // No ExecutionContext (tests / plain fetch): run inline.
    return p;
  }
}
