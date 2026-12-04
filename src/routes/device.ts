/**
 * RFC 8628 device authorization grant + device-bound refresh tokens.
 *
 * Wire contract consumed by Tamma Desktop (Wave 16B):
 *   POST /api/v1/device/start     { device_id, key_thumbprint, label? }
 *   POST /api/v1/device/approve   { user_code }            (session + CSRF)
 *   POST /api/v1/device/deny      { user_code }            (session + CSRF)
 *   POST /api/v1/device/poll      { device_code, device_id, key_thumbprint }
 *   POST /api/v1/token/refresh    { refresh_token, device_id, key_thumbprint }
 *   POST /api/v1/token/revoke     { refresh_token, device_id, key_thumbprint }
 *   POST /api/v1/devices/:deviceId/revoke                   (session + CSRF)
 */
import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { origin, waitUntil } from "../context";
import { isSeatTier, type SeatTier } from "../env";
import { notifyBrainRevoke } from "../lib/brain";
import { ctEqual, randomBytes, randomId, randomToken, sha256B64url } from "../lib/crypto";
import { apiError, isFormRequest, readFields, str } from "../lib/http";
import { getKeyring, mintSeatJwt, SeatKeyConfigError, ttlFromEnv, DEFAULT_ISSUER } from "../lib/seat";
import { csrfOk } from "../lib/session";
import {
  isKeyThumbprint,
  isOpaqueToken,
  isValidId,
  normalizeUserCode,
  sanitizeLabel,
  USER_CODE_ALPHABET,
} from "../lib/validate";
import { isBetaOn } from "../lib/beta";
import { verifyKeyProof } from "../lib/device-auth";
import { planEntitlement, testSeatOfAccount, TEST_SEAT_REFRESH_MIN_INTERVAL_MS, type TestSeatRow } from "../lib/test-seats";
import { isUserDisabled } from "../lib/users";

export const DEVICE_CODE_TTL_SECONDS = 600;
export const POLL_INTERVAL_SECONDS = 5;
/** Network jitter allowance before answering `slow_down`. */
const POLL_JITTER_MS = 1000;
export const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;

interface DeviceAuthRow {
  device_code_hash: string;
  user_code: string;
  device_id: string;
  key_thumbprint: string;
  label: string | null;
  status: "pending" | "approved" | "denied" | "consumed";
  approved_user_id: string | null;
  approved_account_id: string | null;
  last_polled_at: number | null;
  expires_at: number;
}

export interface DesktopDeviceRow {
  id: string;
  user_id: string;
  account_id: string;
  device_id: string;
  key_thumbprint: string;
  refresh_family_id: string;
  refresh_token_hash: string | null;
  refresh_expires_at: number | null;
  revoked_at: number | null;
  last_seen_at?: number | null;
}

function generateUserCode(): string {
  // 8 chars from a 20-symbol alphabet (~34.6 bits). Rejection sampling
  // (discard bytes ≥ 240) keeps the distribution exactly uniform.
  let out = "";
  while (out.length < 8) {
    for (const b of randomBytes(16)) {
      if (b < 240 && out.length < 8) out += USER_CODE_ALPHABET[b % 20];
    }
  }
  return `${out.slice(0, 4)}-${out.slice(4)}`;
}

// --- refresh tokens ----------------------------------------------------------
// Format: "<family_id>.<secret>" — the family id locates the device row so a
// replayed (already-rotated) token can be detected and the family revoked.

export function newRefreshToken(familyId: string): string {
  return `${familyId}.${randomToken(32)}`;
}

function parseRefreshToken(token: unknown): { familyId: string } | null {
  if (typeof token !== "string" || token.length > 256) return null;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) return null;
  const familyId = token.slice(0, dot);
  const secret = token.slice(dot + 1);
  if (!familyId.startsWith("fam_") || !isValidId(familyId) || !isOpaqueToken(secret, 43, 43)) return null;
  return { familyId };
}

async function liveEntitlement(
  c: Ctx,
  accountId: string,
  testSeat: TestSeatRow | null,
): Promise<{ seatTier: SeatTier; tammaAiEnabled: boolean }> {
  // A test seat's plan is set by the owner only: never Stripe, never the beta program.
  if (testSeat) return planEntitlement(testSeat.plan);
  const acct = await c.env.DB.prepare("SELECT seat_tier, tamma_ai_enabled FROM accounts WHERE id = ?")
    .bind(accountId)
    .first<{ seat_tier: string; tamma_ai_enabled: number }>();
  if (!acct || !isSeatTier(acct.seat_tier)) throw new AccountNotFoundError();
  const seatTier: SeatTier = acct.seat_tier;
  // Beta program: signed-in free accounts are lifted to "pro" so they stay on
  // full Tamma Brain at no cost while the beta is active.
  if (isBetaOn(c.env) && seatTier === "free") return { seatTier: "pro", tammaAiEnabled: true };
  // Real free users receive Tamma AI Lite (`seat_tier: "free"`, `tamma_ai_enabled: true`).
  // Full Tamma Brain still rejects `seat_tier === "free"` via `SeatClaims::has_tamma_ai`.
  if (seatTier === "free") return { seatTier: "free", tammaAiEnabled: true };
  return { seatTier, tammaAiEnabled: acct.tamma_ai_enabled === 1 };
}

/** The seat is a revoked test seat: nothing may be minted for it. */
export class TestSeatRevokedError extends Error {}

/** The account row is missing or has an invalid seat tier: nothing may be minted for it. */
export class AccountNotFoundError extends Error {}

export async function mint(c: Ctx, seat: { userId: string; accountId: string; keyThumbprint: string }) {
  const ring = await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON);
  const testSeat = await testSeatOfAccount(c.env.DB, seat.accountId);
  if (testSeat && (testSeat.revoked_at !== null || testSeat.user_id !== seat.userId)) throw new TestSeatRevokedError();
  const ent = await liveEntitlement(c, seat.accountId, testSeat);
  const { jwt, claims } = await mintSeatJwt(ring, {
    issuer: c.env.SEAT_ISSUER || DEFAULT_ISSUER,
    seatId: seat.userId,
    tenantId: seat.accountId,
    seatTier: ent.seatTier,
    tammaAiEnabled: ent.tammaAiEnabled,
    keyThumbprint: seat.keyThumbprint,
    nowMs: c.var.deps.now(),
    ttlSeconds: ttlFromEnv(c.env.SEAT_JWT_TTL_SECONDS),
    testSeat: testSeat !== null,
  });
  return {
    seat_jwt: jwt,
    expires_at_ms: claims.exp * 1000,
    seat_tier: claims.seat_tier,
    tamma_ai_enabled: claims.tamma_ai_enabled,
  };
}

export function signingUnavailable(c: Ctx, e: unknown) {
  if (e instanceof SeatKeyConfigError) {
    console.error("seat signing keys misconfigured");
    return apiError(c, 503, "issuer_unavailable");
  }
  throw e;
}

async function revokeDeviceRow(c: Ctx, row: Pick<DesktopDeviceRow, "id" | "user_id" | "account_id" | "device_id">) {
  const res = await c.env.DB.prepare(
    "UPDATE desktop_devices SET revoked_at = ?, refresh_token_hash = NULL WHERE id = ? AND revoked_at IS NULL",
  )
    .bind(c.var.deps.now(), row.id)
    .run();
  const revoked = (res.meta.changes ?? 0) > 0;
  if (revoked) {
    await waitUntil(
      c,
      notifyBrainRevoke(c.env, c.var.deps.fetch, { tenantId: row.account_id, seatId: row.user_id, deviceId: row.device_id }),
    );
  }
  return revoked;
}

export const deviceRoutes = new Hono<AppEnv>();

// --- start -------------------------------------------------------------------

deviceRoutes.post("/device/start", async (c) => {
  const body = await readFields(c);
  if (!body) return apiError(c, 400, "invalid_request");
  if (!isValidId(body.device_id)) return apiError(c, 400, "invalid_device_id");
  if (!isKeyThumbprint(body.key_thumbprint)) return apiError(c, 400, "invalid_key_thumbprint");
  if (body.label !== undefined && body.label !== null && typeof body.label !== "string") {
    return apiError(c, 400, "invalid_label");
  }
  const now = c.var.deps.now();
  const deviceCode = randomToken(32);
  const deviceCodeHash = await sha256B64url(deviceCode);
  // Opportunistic cleanup keeps the user_code namespace small.
  await c.env.DB.prepare("DELETE FROM device_auth_requests WHERE expires_at <= ?").bind(now).run();

  let userCode = "";
  for (let attempt = 0; attempt < 5; attempt++) {
    userCode = generateUserCode();
    try {
      await c.env.DB.prepare(
        `INSERT INTO device_auth_requests
           (device_code_hash, user_code, device_id, key_thumbprint, label, status, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`,
      )
        .bind(deviceCodeHash, userCode, body.device_id, body.key_thumbprint, sanitizeLabel(body.label), now + DEVICE_CODE_TTL_SECONDS * 1000, now)
        .run();
      break;
    } catch (e) {
      if (attempt === 4) throw e; // astronomically unlikely user_code collision streak
    }
  }
  const verificationUri = `${origin(c)}/device`;
  c.header("Cache-Control", "no-store");
  return c.json({
    device_code: deviceCode,
    user_code: userCode,
    verification_uri: verificationUri,
    verification_uri_complete: `${verificationUri}?code=${encodeURIComponent(userCode)}`,
    expires_in: DEVICE_CODE_TTL_SECONDS,
    interval: POLL_INTERVAL_SECONDS,
  });
});

// --- approve / deny (browser) ------------------------------------------------

for (const action of ["approve", "deny"] as const) {
  deviceRoutes.post(`/device/${action}`, async (c) => {
    const form = isFormRequest(c);
    const session = c.var.session;
    if (!session) return form ? c.redirect("/login?next=%2Fdevice", 303) : apiError(c, 401, "unauthenticated");
    const body = await readFields(c);
    if (!csrfOk(c, session, body)) return apiError(c, 403, "csrf");
    const userCode = normalizeUserCode(body?.user_code);
    if (!userCode) return form ? c.redirect("/device?error=notfound", 303) : apiError(c, 400, "invalid_user_code");
    const now = c.var.deps.now();
    const row =
      action === "approve"
        ? await c.env.DB.prepare(
            `UPDATE device_auth_requests
                SET status = 'approved', approved_user_id = ?, approved_account_id = ?
              WHERE user_code = ? AND status = 'pending' AND expires_at > ?
              RETURNING user_code`,
          )
            .bind(session.userId, session.accountId, userCode, now)
            .first()
        : await c.env.DB.prepare(
            `UPDATE device_auth_requests SET status = 'denied'
              WHERE user_code = ? AND status = 'pending' AND expires_at > ?
              RETURNING user_code`,
          )
            .bind(userCode, now)
            .first();
    if (!row) return form ? c.redirect("/device?error=notfound", 303) : apiError(c, 404, "not_found");
    const status = action === "approve" ? "approved" : "denied";
    return form ? c.redirect(`/device?result=${status}`, 303) : c.json({ status });
  });
}

// --- poll (desktop) ----------------------------------------------------------

deviceRoutes.post("/device/poll", async (c) => {
  c.header("Cache-Control", "no-store");
  const body = await readFields(c);
  if (!body || !isOpaqueToken(body.device_code, 43, 43) || !isValidId(body.device_id) || !isKeyThumbprint(body.key_thumbprint)) {
    return apiError(c, 400, "invalid_request");
  }
  const now = c.var.deps.now();
  const hash = await sha256B64url(body.device_code);
  const row = await c.env.DB.prepare("SELECT * FROM device_auth_requests WHERE device_code_hash = ?")
    .bind(hash)
    .first<DeviceAuthRow>();
  // Proof of possession of the same (device_id, key) that started the flow.
  const deviceOk = row ? ctEqual(row.device_id, body.device_id) : false;
  const keyOk = row ? ctEqual(row.key_thumbprint, body.key_thumbprint) : false;
  if (!row || !deviceOk || !keyOk) return apiError(c, 400, "invalid_grant");

  if (row.status === "consumed" || row.expires_at <= now) return c.json({ status: "expired" });
  if (row.status === "denied") return c.json({ status: "denied" });

  const throttle = await c.env.DB.prepare(
    `UPDATE device_auth_requests SET last_polled_at = ?
      WHERE device_code_hash = ? AND (last_polled_at IS NULL OR last_polled_at <= ?)
      RETURNING status`,
  )
    .bind(now, hash, now - POLL_INTERVAL_SECONDS * 1000 + POLL_JITTER_MS)
    .first<{ status: DeviceAuthRow["status"] }>();
  if (!throttle) return c.json({ status: "slow_down", interval: POLL_INTERVAL_SECONDS + 5 });
  if (throttle.status === "pending") return c.json({ status: "pending" });
  if (throttle.status !== "approved" || !row.approved_user_id || !row.approved_account_id) {
    return c.json({ status: throttle.status === "denied" ? "denied" : "expired" });
  }
  const userId = row.approved_user_id;
  const accountId = row.approved_account_id;

  const enrolled = await enrollDevice(c, {
    userId,
    accountId,
    deviceId: row.device_id,
    keyThumbprint: row.key_thumbprint,
    label: row.label,
    // Atomic single-use consume: only one poll can win.
    consume: async () => {
      const consumed = await c.env.DB.prepare(
        "UPDATE device_auth_requests SET status = 'consumed' WHERE device_code_hash = ? AND status = 'approved' AND expires_at > ? RETURNING device_code_hash",
      )
        .bind(hash, now)
        .first();
      return consumed !== null;
    },
    onConflict: async () => {
      await c.env.DB.prepare("UPDATE device_auth_requests SET status = 'denied' WHERE device_code_hash = ? AND status = 'approved'")
        .bind(hash)
        .run();
    },
  });
  if (enrolled.kind === "denied") return c.json({ status: "denied", reason: enrolled.reason });
  if (enrolled.kind === "invalid_grant") return apiError(c, 401, "invalid_grant");
  if (enrolled.kind === "consumed") return c.json({ status: "expired" });
  if (enrolled.kind === "unavailable") return enrolled.response;
  return c.json({ status: "approved", ...enrolled.body });
});

export type EnrollResult =
  | { kind: "approved"; body: Record<string, unknown> }
  | { kind: "denied"; reason: "device_revoked" | "device_key_conflict" | "account_disabled" | "seat_revoked" }
  | { kind: "invalid_grant" }
  /** The single-use grant was already used. */
  | { kind: "consumed" }
  | { kind: "unavailable"; response: Response };

/**
 * Enroll (or re-enroll) a desktop device for an account and issue its seat
 * and device refresh token. Shared by the portal device flow and the
 * sign-in-service exchange.
 */
export async function enrollDevice(
  c: Ctx,
  input: {
    userId: string;
    accountId: string;
    deviceId: string;
    keyThumbprint: string;
    label: string | null;
    /** Uses up the grant; false if another request already did. */
    consume: () => Promise<boolean>;
    onConflict?: () => Promise<void>;
  },
): Promise<EnrollResult> {
  const now = c.var.deps.now();
  const { userId, accountId } = input;
  // Device-id hijack / tombstone guard (mirrors tamma-brain's registry): an
  // existing active device id may only be re-enrolled with the same key, and
  // a revoked device id is never resurrected.
  const existing = await c.env.DB.prepare("SELECT * FROM desktop_devices WHERE account_id = ? AND device_id = ?")
    .bind(accountId, input.deviceId)
    .first<DesktopDeviceRow>();
  if (existing && (existing.revoked_at !== null || !ctEqual(existing.key_thumbprint, input.keyThumbprint))) {
    await input.onConflict?.();
    return { kind: "denied", reason: existing.revoked_at !== null ? "device_revoked" : "device_key_conflict" };
  }
  // The sign-in service disabled this person (account events): no new seat.
  if (await isUserDisabled(c.env.DB, userId)) {
    await input.onConflict?.();
    return { kind: "denied", reason: "account_disabled" };
  }

  // Fail before consuming if the issuer cannot sign (misconfiguration).
  try {
    await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON);
  } catch (e) {
    return { kind: "unavailable", response: signingUnavailable(c, e) };
  }

  if (!(await input.consume())) return { kind: "consumed" };

  const familyId = randomId("fam");
  const refreshToken = newRefreshToken(familyId);
  const refreshHash = await sha256B64url(refreshToken);
  if (existing) {
    await c.env.DB.prepare(
      `UPDATE desktop_devices SET user_id = ?, label = COALESCE(?, label), refresh_family_id = ?, refresh_token_hash = ?,
              refresh_expires_at = ?, last_seen_at = ?
        WHERE id = ? AND revoked_at IS NULL`,
    )
      .bind(userId, input.label, familyId, refreshHash, now + REFRESH_TTL_MS, now, existing.id)
      .run();
  } else {
    await c.env.DB.prepare(
      `INSERT INTO desktop_devices
         (id, user_id, account_id, device_id, key_thumbprint, label, refresh_family_id, refresh_token_hash,
          refresh_expires_at, revoked_at, last_seen_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
    )
      .bind(randomId("dev"), userId, accountId, input.deviceId, input.keyThumbprint, input.label, familyId, refreshHash, now + REFRESH_TTL_MS, now, now)
      .run();
  }

  let minted;
  try {
    minted = await mint(c, { userId, accountId, keyThumbprint: input.keyThumbprint });
  } catch (e) {
    // A test seat revoked while this sign-in was in flight: nothing is issued.
    if (e instanceof TestSeatRevokedError) return { kind: "denied", reason: "seat_revoked" };
    // Account deleted or invalid while this sign-in was in flight: fail closed.
    if (e instanceof AccountNotFoundError) return { kind: "invalid_grant" };
    throw e;
  }
  return {
    kind: "approved",
    body: { ...minted, refresh_token: refreshToken, brain_url: c.env.TAMMA_BRAIN_URL ?? "" },
  };
}

// --- refresh (desktop) -------------------------------------------------------

deviceRoutes.post("/token/refresh", async (c) => {
  c.header("Cache-Control", "no-store");
  const body = await readFields(c);
  const parsed = parseRefreshToken(body?.refresh_token);
  if (!body || !parsed || !isValidId(body.device_id) || !isKeyThumbprint(body.key_thumbprint)) {
    return apiError(c, 400, "invalid_request");
  }
  const presented = str(body.refresh_token)!;
  const now = c.var.deps.now();
  const device = await c.env.DB.prepare("SELECT * FROM desktop_devices WHERE refresh_family_id = ?")
    .bind(parsed.familyId)
    .first<DesktopDeviceRow>();
  if (!device) return apiError(c, 401, "invalid_grant");
  const deviceOk = ctEqual(device.device_id, body.device_id);
  const keyOk = ctEqual(device.key_thumbprint, body.key_thumbprint);
  if (!deviceOk || !keyOk || device.revoked_at !== null) return apiError(c, 401, "invalid_grant");
  // Fallback for account events: a disabled person's devices get no new seat.
  if (await isUserDisabled(c.env.DB, device.user_id)) return apiError(c, 401, "account_disabled");

  // A test seat's device must also prove it holds its key, and may refresh
  // only every few seconds. Both checks run before the value is used up.
  const testSeat = await testSeatOfAccount(c.env.DB, device.account_id);
  if (testSeat) {
    if (testSeat.revoked_at !== null) return apiError(c, 401, "invalid_grant");
    const proof = await verifyKeyProof(c, { keyThumbprint: device.key_thumbprint, deviceId: device.device_id, boundSecret: presented });
    if (!proof.ok) return apiError(c, 401, proof.error);
    if (device.last_seen_at != null && now - device.last_seen_at < TEST_SEAT_REFRESH_MIN_INTERVAL_MS && now >= device.last_seen_at) {
      c.header("Retry-After", String(Math.ceil((TEST_SEAT_REFRESH_MIN_INTERVAL_MS - (now - device.last_seen_at)) / 1000)));
      return apiError(c, 429, "slow_down");
    }
  }

  try {
    await getKeyring(c.env.SEAT_SIGNING_KEYS_JSON);
  } catch (e) {
    return signingUnavailable(c, e);
  }

  const presentedHash = await sha256B64url(presented);
  const nextToken = newRefreshToken(parsed.familyId);
  const rotated = await c.env.DB.prepare(
    `UPDATE desktop_devices SET refresh_token_hash = ?, refresh_expires_at = ?, last_seen_at = ?
      WHERE id = ? AND refresh_token_hash = ? AND revoked_at IS NULL AND refresh_expires_at > ?
      RETURNING user_id, account_id`,
  )
    .bind(await sha256B64url(nextToken), now + REFRESH_TTL_MS, now, device.id, presentedHash, now)
    .first<{ user_id: string; account_id: string }>();

  if (!rotated) {
    const current = device.refresh_token_hash;
    if (current !== null && !ctEqual(current, presentedHash)) {
      // A previously-rotated token was replayed: assume theft, kill the family.
      await revokeDeviceRow(c, device);
      return apiError(c, 401, "refresh_token_reused");
    }
    return apiError(c, 401, "invalid_grant");
  }

  let minted;
  try {
    minted = await mint(c, { userId: rotated.user_id, accountId: rotated.account_id, keyThumbprint: device.key_thumbprint });
  } catch (e) {
    if (e instanceof TestSeatRevokedError || e instanceof AccountNotFoundError) return apiError(c, 401, "invalid_grant");
    throw e;
  }
  return c.json({ ...minted, refresh_token: nextToken });
});

// --- revoke (desktop) --------------------------------------------------------

deviceRoutes.post("/token/revoke", async (c) => {
  const body = await readFields(c);
  if (!body || typeof body.refresh_token !== "string" || !isValidId(body.device_id) || !isKeyThumbprint(body.key_thumbprint)) {
    return apiError(c, 400, "invalid_request");
  }
  const parsed = parseRefreshToken(body.refresh_token);
  if (!parsed) return c.json({ revoked: false });
  const device = await c.env.DB.prepare("SELECT * FROM desktop_devices WHERE refresh_family_id = ?")
    .bind(parsed.familyId)
    .first<DesktopDeviceRow>();
  if (!device || device.revoked_at !== null || device.refresh_token_hash === null) return c.json({ revoked: false });
  const presentedHash = await sha256B64url(body.refresh_token);
  const deviceOk = ctEqual(device.device_id, body.device_id);
  const keyOk = ctEqual(device.key_thumbprint, body.key_thumbprint);
  const tokenOk = ctEqual(device.refresh_token_hash, presentedHash);
  if (!deviceOk || !keyOk || !tokenOk) return c.json({ revoked: false });
  return c.json({ revoked: await revokeDeviceRow(c, device) });
});

// --- revoke (browser, account page) ------------------------------------------

deviceRoutes.post("/devices/:deviceId/revoke", async (c) => {
  const form = isFormRequest(c);
  const session = c.var.session;
  if (!session) return form ? c.redirect("/login?next=%2Faccount", 303) : apiError(c, 401, "unauthenticated");
  const body = await readFields(c);
  if (!csrfOk(c, session, body)) return apiError(c, 403, "csrf");
  const deviceId = c.req.param("deviceId");
  if (!isValidId(deviceId)) return apiError(c, 400, "invalid_device_id");
  const row = await c.env.DB.prepare(
    "SELECT id, user_id, account_id, device_id FROM desktop_devices WHERE account_id = ? AND device_id = ? AND revoked_at IS NULL",
  )
    .bind(session.accountId, deviceId)
    .first<Pick<DesktopDeviceRow, "id" | "user_id" | "account_id" | "device_id">>();
  if (!row) return form ? c.redirect("/account", 303) : apiError(c, 404, "not_found");
  const revoked = await revokeDeviceRow(c, row);
  return form ? c.redirect("/account", 303) : c.json({ revoked });
});
