/**
 * Tamma Desktop with the OpenID Connect sign-in service.
 *
 *   GET  /api/v1/sign-in/config
 *        → { oidc: null } or { oidc: { issuer, client_id, display_name, loopback } }
 *   POST /api/v1/device/oidc/exchange
 *        { access_token, device_id, key_thumbprint, label? }
 *        → the same body as an approved `/device/poll`, or `{ status: "denied", reason }`
 *
 * Desktop signs in at the service itself (device code flow, public client),
 * keeps the service's refresh token in the OS keychain, and sends only the
 * short-lived access token here. This site verifies it (ES256, `iss`, `aud` =
 * the Desktop client id, `exp`), uses it once (its `jti`), finds the account
 * linked to (issuer, `properties.id`) or creates a brand-new one, and enrolls
 * the device exactly like the portal device flow. Accounts are never matched
 * by email. The access token is never stored or logged.
 */
import { Hono } from "hono";
import type { AppEnv } from "../context";
import { apiError, readFields, str } from "../lib/http";
import { discover, OidcDiscoveryError, oidcConfig, verifierFor } from "../lib/oidc";
import { CLOCK_LEEWAY_S, OidcTokenError } from "../lib/oidc-jwt";
import { getKeyring } from "../lib/seat";
import { signInWithMethod } from "../lib/users";
import { isKeyThumbprint, isValidId, normalizeEmail, sanitizeLabel } from "../lib/validate";
import { enrollDevice, signingUnavailable } from "./device";

export const oidcDesktopRoutes = new Hono<AppEnv>();

oidcDesktopRoutes.get("/sign-in/config", (c) => {
  c.header("Cache-Control", "no-store");
  const cfg = oidcConfig(c.env);
  if (!cfg || !cfg.desktopClientId) return c.json({ oidc: null });
  return c.json({
    oidc: {
      issuer: cfg.issuer,
      client_id: cfg.desktopClientId,
      display_name: cfg.displayName,
      loopback: cfg.desktopLoopback,
    },
  });
});

oidcDesktopRoutes.post("/device/oidc/exchange", async (c) => {
  c.header("Cache-Control", "no-store");
  const cfg = oidcConfig(c.env);
  if (!cfg || !cfg.desktopClientId) return apiError(c, 404, "not_found");
  const body = await readFields(c);
  const token = str(body?.access_token);
  if (!body || !token || !isValidId(body.device_id) || !isKeyThumbprint(body.key_thumbprint)) {
    return apiError(c, 400, "invalid_request");
  }
  const label = sanitizeLabel(body.label);
  const f = c.var.deps.fetch;
  const now = c.var.deps.now();

  let identity;
  try {
    const ep = await discover(cfg.issuer, f, now);
    identity = await verifierFor(cfg.issuer, cfg.desktopClientId, ep.jwks).verify(token, f, now);
  } catch (e) {
    if (e instanceof OidcDiscoveryError || (e instanceof OidcTokenError && (e.code === "jwks_unavailable" || e.code === "jwks_cooldown"))) {
      console.error(`oidc desktop exchange: ${e.code}`);
      return apiError(c, 503, "oidc_unavailable");
    }
    console.error(`oidc desktop exchange refused${e instanceof OidcTokenError ? `: ${e.code}` : ""}`);
    return apiError(c, 401, "invalid_token");
  }
  if (!identity.jti) return apiError(c, 401, "invalid_token");

  // Fail before using the token up if seats can't be signed (misconfiguration).
  try {
    await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON);
  } catch (e) {
    return signingUnavailable(c, e);
  }
  // Each access token is used once, before anything else happens: a replayed
  // token never creates an account, and a token spent on a refused device
  // can't be tried against another device id.
  const used = await c.env.DB.prepare("INSERT OR IGNORE INTO device_proof_jtis (jti, expires_at) VALUES (?, ?)")
    .bind(`oidc:${cfg.issuer}:${identity.jti}`, (identity.exp + CLOCK_LEEWAY_S) * 1000)
    .run();
  if ((used.meta.changes ?? 0) !== 1) return apiError(c, 401, "token_used");

  const result = await signInWithMethod(
    c.env.DB,
    { kind: "oidc", issuer: cfg.issuer, subject: identity.id, email: normalizeEmail(identity.email) },
    now,
  );
  if (!result.ok) {
    const status = result.reason === "email_in_use" ? 409 : result.reason === "disabled" ? 403 : 400;
    return apiError(c, status, result.reason === "disabled" ? "account_disabled" : result.reason);
  }

  const enrolled = await enrollDevice(c, {
    userId: result.userId,
    accountId: result.accountId,
    deviceId: body.device_id,
    keyThumbprint: body.key_thumbprint,
    label,
    // Already used up above.
    consume: async () => true,
  });
  if (enrolled.kind === "consumed") return apiError(c, 401, "token_used");
  if (enrolled.kind === "invalid_grant") return apiError(c, 401, "invalid_grant");
  if (enrolled.kind === "unavailable") return enrolled.response;
  if (enrolled.kind === "denied") return c.json({ status: "denied", reason: enrolled.reason });
  return c.json({ status: "approved", ...enrolled.body });
});
