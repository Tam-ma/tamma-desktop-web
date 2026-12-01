// Proves that TAMMA_BRAIN_URL reaches the tamma-brain router with its erasure
// log working: erases a synthetic seat the way the Worker does and requires
// `logged: true` in the reply. Only the router adds it, after writing the
// erasure log that is replayed after a backup restore. A reply without it came
// straight from the gateway (wrong URL, or the route is off), and then every
// account-deletion job would stay pending.
//
// Usage: TAMMA_BRAIN_URL=... TAMMA_BRAIN_ADMIN_TOKEN=... node scripts/brain-erase-smoke.mjs [--strict]
// Without --strict a failure is printed as a GitHub Actions warning and the
// script exits 0; with --strict it is an error and the script exits 1.
// The synthetic ids are random and belong to no account. Prints no secrets.

const strict = process.argv.includes("--strict");
const url = (process.env.TAMMA_BRAIN_URL || "").trim();
const token = (process.env.TAMMA_BRAIN_ADMIN_TOKEN || "").trim();

function finish(ok, message) {
  if (ok) {
    console.log(message);
    process.exit(0);
  }
  console.log(`::${strict ? "error" : "warning"}::${message}`);
  process.exit(strict ? 1 : 0);
}

if (!url && !token) finish(false, "tamma-brain is not configured (TAMMA_BRAIN_URL and TAMMA_BRAIN_ADMIN_TOKEN unset); seat erases are skipped");
if (!url || !token) finish(false, "only one of TAMMA_BRAIN_URL and TAMMA_BRAIN_ADMIN_TOKEN is set; seat erases will keep retrying");

let endpoint;
try {
  endpoint = new URL("/v1/seats/erase", url);
} catch {
  finish(false, "TAMMA_BRAIN_URL is not a valid URL");
}
const host = endpoint.host;

const suffix = crypto.randomUUID();
const body = { tenant_id: `smoke-desktop-web-${suffix}`, seat_id: `smoke-seat-${suffix}` };

let res;
try {
  res = await fetch(endpoint, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
} catch (e) {
  finish(false, `tamma-brain at ${host} is unreachable: ${e?.name ?? "error"}`);
}

const text = await res.text();
if (!res.ok) finish(false, `tamma-brain at ${host} answered the synthetic erase with HTTP ${res.status}`);
let reply;
try {
  reply = JSON.parse(text);
} catch {
  finish(false, `tamma-brain at ${host} answered 2xx with a body that is not JSON (wrong host?)`);
}
if (reply?.logged !== true) {
  finish(false, `tamma-brain at ${host} erased the synthetic seat but did not log it: TAMMA_BRAIN_URL must reach the router with its route on (https://brain.tamma.dev). Account-deletion jobs stay pending until it does`);
}
finish(true, `tamma-brain at ${host}: synthetic erase logged (seat ${body.seat_id})`);
