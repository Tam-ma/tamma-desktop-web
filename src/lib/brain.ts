/**
 * Optional tamma-brain integration: tombstone a revoked device immediately
 * via the brain's admin `POST /v1/devices/revoke`. Best-effort — D1 is the
 * source of truth and the seat JWT (≤1h, default 15 min) expires anyway.
 */
import type { Env } from "../env";

export async function notifyBrainRevoke(
  env: Env,
  fetchImpl: typeof fetch,
  target: { tenantId: string; seatId: string; deviceId: string },
): Promise<boolean> {
  if (!env.TAMMA_BRAIN_URL || !env.TAMMA_BRAIN_ADMIN_TOKEN) return false;
  let url: URL;
  try {
    url = new URL("/v1/devices/revoke", env.TAMMA_BRAIN_URL);
  } catch {
    return false;
  }
  try {
    const res = await fetchImpl(url.toString(), {
      method: "POST",
      headers: { Authorization: `Bearer ${env.TAMMA_BRAIN_ADMIN_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ device_id: target.deviceId, tenant_id: target.tenantId, seat_id: target.seatId }),
      signal: AbortSignal.timeout(5000),
    });
    return res.ok;
  } catch {
    console.error("tamma-brain revoke notification failed");
    return false;
  }
}
