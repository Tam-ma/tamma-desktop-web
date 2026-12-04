/**
 * Minimal structural D1 interface. `D1Database` from Cloudflare satisfies it
 * at runtime; tests back it with `node:sqlite`. Declaring it here keeps `src/`
 * free of Workers-only global types so it typechecks under Node as well.
 */
export interface DbStatement {
  bind(...values: unknown[]): DbStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ meta: { changes?: number } }>;
}

export interface Db {
  prepare(sql: string): DbStatement;
  /** Runs the statements in one transaction; each result carries `meta.changes` like D1's. */
  batch(statements: DbStatement[]): Promise<Array<{ meta?: { changes?: number } }>>;
}

export interface AssetsFetcher {
  fetch(request: Request): Promise<Response>;
}

/** A Workers rate-limiting binding (wrangler `ratelimits`). */
export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  DB: Db;
  ASSETS?: AssetsFetcher;
  /**
   * Optional per-client limit on `POST /api/v1/test-seats/enroll`. Unset =
   * no limit beyond the code itself (a miss costs one read and no write).
   */
  TEST_SEAT_ENROLL_LIMITER?: RateLimiter;

  // ---- plain vars (wrangler.jsonc "vars") ----
  /** "production" | "development" | "test". Anything but "production" enables dev conveniences. */
  ENVIRONMENT?: string;
  /** Canonical public origin, e.g. https://desktop.example.com. Defaults to the request origin. */
  PUBLIC_ORIGIN?: string;
  /** Seat JWT `iss`. Defaults to "tamma-desktop-id". */
  SEAT_ISSUER?: string;
  /** Seat JWT lifetime in seconds (60..3600). Defaults to 900. */
  SEAT_JWT_TTL_SECONDS?: string;
  /** Sender address for magic-link email. */
  EMAIL_FROM?: string;
  /** "on" = beta program: every signed-in account gets Tamma AI at no cost. */
  BETA_PROGRAM?: string;
  /** Base URL for desktop downloads (GitHub releases page or CDN). */
  DOWNLOAD_BASE_URL?: string;
  /** Link to the separate Tamma SaaS product. */
  TAMMA_SAAS_URL?: string;
  /**
   * OpenID Connect sign-in service (an OpenAuth issuer, e.g. Hamza Labs
   * Auth), used with PKCE; confidential when OIDC_CLIENT_SECRET is set.
   * Sign-in with it is offered only when issuer and client id are both set.
   * The issuer is an https origin (plus optional path), no trailing slash.
   */
  OIDC_ISSUER?: string;
  OIDC_CLIENT_ID?: string;
  /** Name shown on the button, e.g. "Hamza Labs". Defaults to "your Tamma ID". */
  OIDC_DISPLAY_NAME?: string;
  /** The service's per-client theme id, sent as `theme` on authorize (≤128 chars). Optional. */
  OIDC_THEME?: string;
  /** Tamma Desktop's public client id at the service. Unset = Desktop keeps the portal device flow. */
  OIDC_DESKTOP_CLIENT_ID?: string;
  /** "on" = Desktop may also use the loopback redirect (127.0.0.1). Off by default. */
  OIDC_DESKTOP_LOOPBACK?: string;
  /** The client the service's account events (RFC 8935) are addressed to; defaults to OIDC_CLIENT_ID. */
  OIDC_EVENTS_CLIENT_ID?: string;

  // ---- secrets (wrangler secret put) ----
  SEAT_SIGNING_KEYS_JSON?: string;
  SESSION_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  /** Set = this site is a confidential client of the OIDC service (HTTP Basic at its token endpoint). */
  OIDC_CLIENT_SECRET?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_PRICE_PRO?: string;
  STRIPE_PRICE_TEAM?: string;
  RESEND_API_KEY?: string;
  TAMMA_BRAIN_URL?: string;
  TAMMA_BRAIN_ADMIN_TOKEN?: string;
  /** Comma-separated allowlist of admin emails for `/admin` Brainalytics console. Fail-closed when unset/empty. */
  ADMIN_EMAILS?: string;
}

export type SeatTier = "free" | "pro" | "team" | "enterprise";

export const SEAT_TIERS: readonly SeatTier[] = ["free", "pro", "team", "enterprise"];

export function isSeatTier(v: unknown): v is SeatTier {
  return typeof v === "string" && (SEAT_TIERS as readonly string[]).includes(v);
}
