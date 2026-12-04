/**
 * Optional tamma-brain integration:
 *  - Device revocation tombstoning (`POST /v1/devices/revoke`)
 *  - Brainalytics Admin Console (`GET /v1/admin/analytics`, cells & packs)
 *
 * Every call uses `TAMMA_BRAIN_URL` + `TAMMA_BRAIN_ADMIN_TOKEN` with a 5s
 * timeout and never echoes secrets or upstream internals in error messages.
 */
import type { Env } from "../env";

export interface BrainAnalyticsTotals {
  requests_total: number;
  status_2xx: number;
  status_4xx: number;
  status_5xx: number;
  runs_started: number;
  children_spawned: number;
  idempotent_replays: number;
  auth_failures: number;
  entitlement_denied: number;
  rate_limited: number;
  anomaly_blocked: number;
  devices_revoked: number;
  cell_failures: number;
  audit_written: number;
  audit_dropped: number;
  /** Owner-made test seats' runs, kept out of `runs_started` (older tamma-brain: absent). */
  test_seat_runs_started?: number;
  test_seat_children_spawned?: number;
  test_seat_rate_limited?: number;
}

export interface BrainRouteMetrics {
  route: string;
  total: number;
  status_2xx: number;
  status_4xx: number;
  status_5xx: number;
  avg_ms: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
}

export interface BrainPackSummary {
  total: number;
  active: number;
  canary: number;
  draining: number;
  retired: number;
  active_version?: string | null;
}

export interface BrainCellSummary {
  total: number;
  active: number;
  draining: number;
  offline: number;
  desktop_total: number;
  desktop_active: number;
  saas_total: number;
  saas_active: number;
}

export interface BrainAnalyticsSnapshot {
  generated_at_ms: number;
  uptime_seconds: number;
  backend: string;
  audit_healthy: boolean;
  totals: BrainAnalyticsTotals;
  routes: BrainRouteMetrics[];
  packs: BrainPackSummary;
  cells: BrainCellSummary;
}

export type BrainCellPool = "desktop" | "saas";
export type BrainCellStatus = "active" | "draining" | "offline";

export interface BrainCellInfo {
  cell_id: string;
  pool: BrainCellPool;
  base_url: string;
  region: string;
  status: BrainCellStatus;
  weight: number;
  max_tenants: number;
}

export interface BrainCellListResponse {
  cells: BrainCellInfo[];
}

export type BrainPackState = "active" | "canary" | "draining" | "retired";

export interface BrainWorkflowVersionInfo {
  workflow_id: string;
  workflow_version: string;
  child_only: boolean;
}

export interface BrainPackInfo {
  pack_id: string;
  pack_version: string;
  state: BrainPackState;
  canary_tenants: string[];
  published_at_ms: number;
  workflows: BrainWorkflowVersionInfo[];
}

export interface BrainPackListResponse {
  packs: BrainPackInfo[];
}

export type BrainErrorReason = "unconfigured" | "misconfigured" | "unauthorized" | "unreachable" | "http_error" | "bad_response";

export type BrainResult<T> =
  | { ok: true; data: T }
  | { ok: false; reason: BrainErrorReason; status?: number };

export function isBrainConfigured(env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">): boolean {
  if (!env.TAMMA_BRAIN_URL || !env.TAMMA_BRAIN_ADMIN_TOKEN) return false;
  try {
    const u = new URL(env.TAMMA_BRAIN_URL);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

async function brainAdminRequest<T>(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
  method: "GET" | "POST",
  path: string,
  body?: unknown,
): Promise<BrainResult<T>> {
  if (!env.TAMMA_BRAIN_URL && !env.TAMMA_BRAIN_ADMIN_TOKEN) {
    return { ok: false, reason: "unconfigured" };
  }
  // Only one of the two set, or a bad URL: a deployment mistake, not
  // "no tamma-brain". Callers that must not lose work (seat erase) retry.
  if (!env.TAMMA_BRAIN_URL || !env.TAMMA_BRAIN_ADMIN_TOKEN) {
    return { ok: false, reason: "misconfigured" };
  }
  let url: URL;
  try {
    url = new URL(path, env.TAMMA_BRAIN_URL);
  } catch {
    return { ok: false, reason: "misconfigured" };
  }
  try {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${env.TAMMA_BRAIN_ADMIN_TOKEN}`,
      Accept: "application/json",
    };
    const init: RequestInit = {
      method,
      headers,
      signal: AbortSignal.timeout(5000),
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const res = await fetchImpl(url.toString(), init);
    if (res.status === 401 || res.status === 403) {
      return { ok: false, reason: "unauthorized", status: res.status };
    }
    if (!res.ok) {
      return { ok: false, reason: "http_error", status: res.status };
    }
    // A 2xx with an empty body (e.g. 204) is still a success. A 2xx whose
    // body is not JSON is not: it may come from the wrong host (a proxy or a
    // parked page), and for an erase the safe answer is to retry.
    const text = await res.text();
    if (text.trim() === "") return { ok: true, data: undefined as T };
    try {
      return { ok: true, data: JSON.parse(text) as T };
    } catch {
      return { ok: false, reason: "bad_response", status: res.status };
    }
  } catch {
    return { ok: false, reason: "unreachable" };
  }
}

export async function notifyBrainRevoke(
  env: Env,
  fetchImpl: typeof fetch,
  target: { tenantId: string; seatId: string; deviceId: string },
): Promise<boolean> {
  const res = await brainAdminRequest<unknown>(env, fetchImpl, "POST", "/v1/devices/revoke", {
    device_id: target.deviceId,
    tenant_id: target.tenantId,
    seat_id: target.seatId,
  });
  if (!res.ok && res.reason !== "unconfigured") {
    console.error("tamma-brain revoke notification failed");
  }
  // Without tamma-brain configured there is nothing to revoke there.
  return res.ok || res.reason === "unconfigured";
}

/**
 * Erase everything tamma-brain holds for a seat (account deletion): the
 * gateway's device keys and the Tamma AI Lite seat storage. Resolves to:
 *   - `done`: erased and recorded in the erasure log, or tamma-brain isn't
 *     configured (so it holds nothing);
 *   - `retry`: brain unreachable / error / endpoint not deployed yet, or the
 *     reply lacks `logged: true`.
 *
 * Only the tamma-brain router writes the erasure log (replayed after a backup
 * restore) and only it adds `logged: true`. A reply without it came straight
 * from the gateway with the route off, so the erase could be undone by a
 * restore: keep the job pending until the router logs it.
 */
export async function brainEraseSeat(
  env: Env,
  fetchImpl: typeof fetch,
  target: { tenantId: string; seatId: string },
): Promise<"done" | "retry"> {
  const res = await brainAdminRequest<unknown>(env, fetchImpl, "POST", "/v1/seats/erase", {
    tenant_id: target.tenantId,
    seat_id: target.seatId,
  });
  if (res.ok) {
    const logged = (res.data as { logged?: unknown } | undefined)?.logged === true;
    if (logged) return "done";
    console.error("tamma-brain seat erase was not logged (router route off?); will retry");
    return "retry";
  }
  if (res.reason === "unconfigured") {
    // Without tamma-brain configured there is nothing to erase there. In
    // production that would mean the secrets were removed: say so loudly.
    if (env.ENVIRONMENT === "production") console.warn("tamma-brain is not configured; seat erase skipped");
    return "done";
  }
  console.error(`tamma-brain seat erase failed: ${res.reason}${res.status ? ` ${res.status}` : ""}`);
  return "retry";
}

export function fetchBrainAnalytics(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
): Promise<BrainResult<BrainAnalyticsSnapshot>> {
  return brainAdminRequest<BrainAnalyticsSnapshot>(env, fetchImpl, "GET", "/v1/admin/analytics");
}

export function fetchBrainCells(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
): Promise<BrainResult<BrainCellListResponse>> {
  return brainAdminRequest<BrainCellListResponse>(env, fetchImpl, "GET", "/v1/admin/cells");
}

export function fetchBrainPacks(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
): Promise<BrainResult<BrainPackListResponse>> {
  return brainAdminRequest<BrainPackListResponse>(env, fetchImpl, "GET", "/v1/admin/packs");
}

export function brainRegisterCell(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
  payload: {
    cell_id: string;
    pool: BrainCellPool;
    base_url: string;
    region: string;
    weight: number;
    max_tenants: number;
  },
): Promise<BrainResult<BrainCellListResponse>> {
  return brainAdminRequest<BrainCellListResponse>(env, fetchImpl, "POST", "/v1/admin/cells/register", payload);
}

export function brainDrainCell(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
  cellId: string,
): Promise<BrainResult<BrainCellListResponse>> {
  return brainAdminRequest<BrainCellListResponse>(env, fetchImpl, "POST", "/v1/admin/cells/drain", { cell_id: cellId });
}

export function brainOfflineCell(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
  cellId: string,
): Promise<BrainResult<BrainCellListResponse>> {
  return brainAdminRequest<BrainCellListResponse>(env, fetchImpl, "POST", "/v1/admin/cells/offline", { cell_id: cellId });
}

export function brainActivatePack(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
  packVersion: string,
): Promise<BrainResult<BrainPackListResponse>> {
  return brainAdminRequest<BrainPackListResponse>(env, fetchImpl, "POST", "/v1/admin/packs/activate", {
    pack_version: packVersion,
  });
}

export function brainRetirePack(
  env: Pick<Env, "TAMMA_BRAIN_URL" | "TAMMA_BRAIN_ADMIN_TOKEN">,
  fetchImpl: typeof fetch,
  packVersion: string,
): Promise<BrainResult<BrainPackListResponse>> {
  return brainAdminRequest<BrainPackListResponse>(env, fetchImpl, "POST", "/v1/admin/packs/retire", {
    pack_version: packVersion,
  });
}
