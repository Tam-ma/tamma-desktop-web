/**
 * Action levels v2: per-account overrides, MCP labels and tutorial completion.
 * Contract for Tamma Desktop: docs/ACTION-LEVELS.md.
 *
 * Device (seat token + device-key proof, src/lib/device-auth.ts):
 *   GET  /api/v1/action-levels
 *   PUT  /api/v1/action-levels                       { base_revision, document, confirmation_token? }
 *   POST /api/v1/action-levels/confirmations         { base_revision, document }
 *   POST /api/v1/action-levels/confirmations/poll    { confirmation_token }
 * Browser (session + CSRF):
 *   POST /api/v1/action-levels/web/set               { revision, id, level | reset, acknowledged?, confirmed? }
 *   POST /api/v1/action-levels/confirm/approve       { ref }
 *   POST /api/v1/action-levels/confirm/deny          { ref }
 * Pages:
 *   GET  /account/action-levels/review?id&level&revision
 *   GET  /action-levels/confirm?ref
 *
 * R1 (only a person writes): a web write is a signed-in person clicking in
 * the browser. A device write that makes anything more automatic must carry a
 * confirmation that the same person approved by clicking Confirm on this
 * site; holding the seat token and device key is not enough. A device write
 * that only tightens (raises levels, resets, removes labels) needs only the
 * seat token and device proof.
 */
import { Hono } from "hono";
import type { AppEnv, Ctx } from "../context";
import { origin } from "../context";
import {
  ALWAYS_ASK,
  applyProposal,
  diff,
  FRESH_SIGN_IN_WINDOW_MS,
  fingerprint,
  isAcceptedAcknowledgement,
  isLocked,
  loadDoc,
  MAX_DOC_BODY_BYTES,
  shippedAction,
  shippedMatrix,
  toProposal,
  validateProposal,
  warningsFor,
  type ActionLevelsDoc,
  type Change,
  type ProposedDoc,
} from "../lib/action-levels";
import { ctEqual, randomToken, sha256B64url } from "../lib/crypto";
import { authenticateDevice, type DeviceCaller } from "../lib/device-auth";
import { apiError, isFormRequest, readFields, str, type Fields } from "../lib/http";
import { csrfOk, isFreshSignIn } from "../lib/session";
import { isOpaqueToken } from "../lib/validate";
import { ConfirmDeviceChangePage, ReviewChangePage, type ConfirmState } from "../views/action-levels";
import { pageProps, renderPage } from "../views/render";

export const CONFIRMATION_TTL_MS = 10 * 60 * 1000;
export const CONFIRMATION_POLL_INTERVAL_SECONDS = 3;
const MAX_PENDING_CONFIRMATIONS = 5;
const FRESH_MINUTES = FRESH_SIGN_IN_WINDOW_MS / 60_000;

interface ConfirmationRow {
  token_hash: string;
  account_id: string;
  user_id: string;
  device_id: string;
  key_thumbprint: string;
  base_revision: number;
  fingerprint: string;
  proposed_json: string;
  needs_fresh: number;
  status: "pending" | "approved" | "denied" | "used";
  approved_at: number | null;
  fresh_auth_at: number | null;
  expires_at: number;
}

function docResponse(doc: ActionLevelsDoc) {
  const m = shippedMatrix();
  return {
    document: doc,
    revision: doc.revision,
    matrix: { version: m.version, acknowledge: m.acknowledge, locked: m.locked },
    fresh_sign_in_window_seconds: FRESH_SIGN_IN_WINDOW_MS / 1000,
  };
}

function parseRevision(v: unknown): number | null {
  const n = typeof v === "string" && v.length > 0 && v.length <= 10 ? Number(v) : v;
  return typeof n === "number" && Number.isInteger(n) && n >= 0 ? n : null;
}

async function deviceAuth(c: Ctx, singleUse: boolean): Promise<DeviceCaller | Response> {
  c.header("Cache-Control", "no-store");
  const r = await authenticateDevice(c, { singleUse });
  return r.ok ? r.caller : c.json({ error: r.error }, r.status);
}

/** Shared parsing for a device write: base revision, validated proposal, current document and the change list. */
async function readDeviceProposal(
  c: Ctx,
  caller: DeviceCaller,
): Promise<Response | { body: Fields; base: number; current: ActionLevelsDoc; proposal: ProposedDoc; changes: Change[] }> {
  // The whole document travels in the body, so this cap is larger than the default.
  const body = await readFields(c, MAX_DOC_BODY_BYTES);
  if (!body || isFormRequest(c)) return apiError(c, 400, "invalid_request");
  const base = parseRevision(body.base_revision);
  if (base === null) return c.json({ error: "invalid_request", detail: "base_revision must be a non-negative integer" }, 400);
  const current = await loadDoc(c.env.DB, caller.accountId);
  const v = validateProposal(body.document, current);
  if (!v.ok) return c.json(v.err, v.err.error === "locked_action" ? 403 : 400);
  if (base !== current.revision) return c.json({ error: "stale_revision", ...docResponse(current) }, 409);
  return { body, base, current, proposal: v.doc, changes: diff(current, v.doc) };
}

export const actionLevelApiRoutes = new Hono<AppEnv>();

// --- device: read ------------------------------------------------------------

actionLevelApiRoutes.get("/action-levels", async (c) => {
  const caller = await deviceAuth(c, false);
  if (caller instanceof Response) return caller;
  return c.json(docResponse(await loadDoc(c.env.DB, caller.accountId)));
});

// --- device: write -----------------------------------------------------------

actionLevelApiRoutes.put("/action-levels", async (c) => {
  const caller = await deviceAuth(c, true);
  if (caller instanceof Response) return caller;
  const r = await readDeviceProposal(c, caller);
  if (r instanceof Response) return r;
  const { body, base, current, proposal, changes } = r;
  if (changes.length === 0) return c.json({ ...docResponse(current), changed: false });

  const now = c.var.deps.now();
  const loosens = changes.some((ch) => ch.loosens);
  const needsFresh = changes.some((ch) => ch.needsFresh);
  let tokenHash: string | null = null;
  if (loosens) {
    // R1: making anything more automatic needs a person's click on this site.
    const token = body.confirmation_token;
    if (!isOpaqueToken(token, 43, 43)) return c.json({ error: "confirmation_required", needs_fresh_sign_in: needsFresh }, 403);
    tokenHash = await sha256B64url(token);
    const row = await c.env.DB.prepare("SELECT * FROM action_level_confirmations WHERE token_hash = ?").bind(tokenHash).first<ConfirmationRow>();
    const mine =
      row !== null &&
      row.account_id === caller.accountId &&
      row.device_id === caller.deviceId &&
      ctEqual(row.key_thumbprint, caller.keyThumbprint) &&
      row.expires_at > now;
    if (!row || !mine) return apiError(c, 403, "confirmation_invalid");
    if (row.status === "pending") return apiError(c, 403, "confirmation_pending");
    if (row.status === "denied") return apiError(c, 403, "confirmation_denied");
    if (row.status === "used") return apiError(c, 403, "confirmation_used");
    if (row.base_revision !== base || !ctEqual(row.fingerprint, await fingerprint(base, proposal))) {
      return apiError(c, 403, "confirmation_mismatch");
    }
    if (needsFresh) {
      const fresh =
        row.fresh_auth_at !== null &&
        row.approved_at !== null &&
        row.approved_at - row.fresh_auth_at <= FRESH_SIGN_IN_WINDOW_MS &&
        now - row.approved_at <= FRESH_SIGN_IN_WINDOW_MS;
      if (!fresh) return apiError(c, 403, "fresh_sign_in_required");
    }
  }

  const stored = await applyProposal(
    {
      db: c.env.DB,
      accountId: caller.accountId,
      userId: caller.userId,
      setOn: "desktop",
      deviceId: caller.deviceId,
      freshAuth: needsFresh,
      nowMs: now,
      ...(tokenHash
        ? {
            onWin: (writeId: string) =>
              c.env.DB.prepare(
                `UPDATE action_level_confirmations SET status = 'used'
                  WHERE token_hash = ? AND status = 'approved'
                    AND EXISTS (SELECT 1 FROM action_level_docs WHERE account_id = ? AND write_id = ?)`,
              ).bind(tokenHash, caller.accountId, writeId),
          }
        : {}),
    },
    current,
    proposal,
    changes,
  );
  if (!stored) return c.json({ error: "stale_revision", ...docResponse(await loadDoc(c.env.DB, caller.accountId)) }, 409);
  return c.json({ ...docResponse(stored), changed: true });
});

// --- device: ask the person to confirm a loosening change -------------------

actionLevelApiRoutes.post("/action-levels/confirmations", async (c) => {
  const caller = await deviceAuth(c, true);
  if (caller instanceof Response) return caller;
  const r = await readDeviceProposal(c, caller);
  if (r instanceof Response) return r;
  const { base, proposal, changes } = r;
  if (!changes.some((ch) => ch.loosens)) return apiError(c, 400, "confirmation_not_needed");

  const now = c.var.deps.now();
  // Keep expired requests for a day (like the hourly cleanup), so a device
  // polling one still hears "expired" rather than "not found".
  await c.env.DB.prepare("DELETE FROM action_level_confirmations WHERE expires_at <= ?").bind(now - 24 * 60 * 60 * 1000).run();
  // Only requests still waiting count: expired ones are kept a day for polling but can't be answered.
  const pending = await c.env.DB.prepare(
    "SELECT COUNT(*) AS n FROM action_level_confirmations WHERE account_id = ? AND status = 'pending' AND expires_at > ?",
  )
    .bind(caller.accountId, now)
    .first<{ n: number }>();
  if ((pending?.n ?? 0) >= MAX_PENDING_CONFIRMATIONS) return apiError(c, 429, "too_many_pending");

  const token = randomToken(32);
  const ref = randomToken(32);
  const needsFresh = changes.some((ch) => ch.needsFresh);
  await c.env.DB.prepare(
    `INSERT INTO action_level_confirmations
       (token_hash, ref_hash, account_id, user_id, device_id, key_thumbprint, base_revision, fingerprint, proposed_json,
        needs_fresh, status, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
  )
    .bind(
      await sha256B64url(token),
      await sha256B64url(ref),
      caller.accountId,
      caller.userId,
      caller.deviceId,
      caller.keyThumbprint,
      base,
      await fingerprint(base, proposal),
      JSON.stringify(proposal),
      needsFresh ? 1 : 0,
      now + CONFIRMATION_TTL_MS,
      now,
    )
    .run();
  return c.json({
    confirmation_token: token,
    verification_uri_complete: `${origin(c)}/action-levels/confirm?ref=${encodeURIComponent(ref)}`,
    expires_in: CONFIRMATION_TTL_MS / 1000,
    interval: CONFIRMATION_POLL_INTERVAL_SECONDS,
    needs_fresh_sign_in: needsFresh,
  });
});

actionLevelApiRoutes.post("/action-levels/confirmations/poll", async (c) => {
  const caller = await deviceAuth(c, false);
  if (caller instanceof Response) return caller;
  const body = await readFields(c);
  if (!body || !isOpaqueToken(body.confirmation_token, 43, 43)) return apiError(c, 400, "invalid_request");
  const row = await c.env.DB.prepare("SELECT * FROM action_level_confirmations WHERE token_hash = ?")
    .bind(await sha256B64url(body.confirmation_token))
    .first<ConfirmationRow>();
  if (!row || row.account_id !== caller.accountId || row.device_id !== caller.deviceId || !ctEqual(row.key_thumbprint, caller.keyThumbprint)) {
    return apiError(c, 404, "not_found");
  }
  if (row.expires_at <= c.var.deps.now() && row.status !== "used") return c.json({ status: "expired" });
  return c.json({ status: row.status });
});

// --- browser: set or reset one action's level ---------------------------------

type WebOutcome = "saved" | "stale" | "locked" | "invalid" | "unchanged";

actionLevelApiRoutes.post("/action-levels/web/set", async (c) => {
  const form = isFormRequest(c);
  const s = c.var.session;
  if (!s) return form ? c.redirect("/login?next=%2Faccount", 303) : apiError(c, 401, "unauthenticated");
  const body = await readFields(c);
  if (!csrfOk(c, s, body)) return apiError(c, 403, "csrf");
  const done = (outcome: WebOutcome, status: 200 | 400 | 403 | 409 = 200, extra: Record<string, unknown> = {}) =>
    form ? c.redirect(`/account?al=${outcome}#action-levels`, 303) : c.json({ result: outcome, ...extra }, status);

  const id = str(body?.id) ?? "";
  const action = shippedAction(id);
  if (!action) return done("invalid", 400);
  if (isLocked(id)) return done("locked", 403);
  const revision = parseRevision(body?.revision);
  const reset = str(body?.reset) === "1" || body?.reset === true;
  const rawLevel = typeof body?.level === "string" ? Number(body.level) : body?.level;
  const level = reset ? null : typeof rawLevel === "number" && Number.isInteger(rawLevel) && rawLevel >= 1 && rawLevel <= ALWAYS_ASK ? rawLevel : NaN;
  if (revision === null || Number.isNaN(level)) return done("invalid", 400);

  const current = await loadDoc(c.env.DB, s.accountId);
  if (revision !== current.revision) return done("stale", 409, { revision: current.revision });

  const proposal = toProposal(current);
  proposal.override = proposal.override.filter((o) => o.id !== id);
  const ack = str(body?.acknowledged);
  const prevAck = current.override.find((o) => o.id === id)?.acknowledged;
  if (level !== null) {
    const entry: ProposedDoc["override"][number] = { id, level, shipped_seen: action.level };
    if (action.level === ALWAYS_ASK && level < ALWAYS_ASK) {
      // A fresh acceptance, or (for a change that only tightens) the one already given.
      const keep = isAcceptedAcknowledgement(ack) ? ack : isAcceptedAcknowledgement(prevAck) ? prevAck : undefined;
      if (keep !== undefined) entry.acknowledged = keep;
    }
    proposal.override.push(entry);
  }
  const changes = diff(current, proposal);
  if (changes.length === 0) return done("unchanged");

  // Judge the change by the level the person asked for: without the accepted
  // warning an always-ask override would be stored suspended, which must not
  // make it look like it isn't loosening.
  const intended = toProposal(current);
  intended.override = proposal.override.map((o) =>
    o.id === id && action.level === ALWAYS_ASK && o.level < ALWAYS_ASK ? { ...o, acknowledged: shippedMatrix().acknowledge } : o,
  );
  const intendedChanges = diff(current, intended);
  // Warnings (and their second confirmation) apply only to a change that
  // makes Tamma do more by itself. Lowering an always-ask action also needs
  // the accepted warning text and a fresh sign-in (owner answer v2-9).
  const loosens = intendedChanges.some((ch) => ch.loosens);
  const warnings = level === null || !loosens ? [] : warningsFor(id, level);
  const needsFresh = intendedChanges.some((ch) => ch.needsFresh);
  const fresh = isFreshSignIn(s, c.var.deps.now(), FRESH_SIGN_IN_WINDOW_MS);
  const missing =
    warnings.includes("always_ask") && !isAcceptedAcknowledgement(ack)
      ? "acknowledgement_required"
      : warnings.length > 0 && str(body?.confirmed) !== "1" && body?.confirmed !== true
        ? "warning_confirmation_required"
        : needsFresh && !fresh
          ? "fresh_sign_in_required"
          : null;
  if (missing) {
    if (form) {
      return c.redirect(`/account/action-levels/review?id=${encodeURIComponent(id)}&level=${level}&revision=${current.revision}`, 303);
    }
    return c.json({ error: missing, warnings, fresh_sign_in_window_seconds: FRESH_SIGN_IN_WINDOW_MS / 1000 }, 403);
  }

  const v = validateProposal(proposal, current);
  if (!v.ok) return done("invalid", 400, { error: v.err });
  const stored = await applyProposal(
    { db: c.env.DB, accountId: s.accountId, userId: s.userId, setOn: "web", deviceId: null, freshAuth: needsFresh, nowMs: c.var.deps.now() },
    current,
    v.doc,
    changes,
  );
  if (!stored) return done("stale", 409);
  return done("saved", 200, { revision: stored.revision });
});

// --- browser: answer a device's confirmation request ------------------------

async function findConfirmation(c: Ctx, ref: unknown, s: { accountId: string; userId: string }): Promise<ConfirmationRow | null> {
  if (!isOpaqueToken(ref, 43, 43)) return null;
  const row = await c.env.DB.prepare("SELECT * FROM action_level_confirmations WHERE ref_hash = ?")
    .bind(await sha256B64url(ref))
    .first<ConfirmationRow>();
  // Only the person whose device asked can answer; anyone else sees "not found".
  if (!row || row.account_id !== s.accountId || row.user_id !== s.userId || row.status !== "pending" || row.expires_at <= c.var.deps.now()) {
    return null;
  }
  return row;
}

for (const answer of ["approve", "deny"] as const) {
  actionLevelApiRoutes.post(`/action-levels/confirm/${answer}`, async (c) => {
    const form = isFormRequest(c);
    const s = c.var.session;
    if (!s) return form ? c.redirect("/login?next=%2Faccount", 303) : apiError(c, 401, "unauthenticated");
    const body = await readFields(c);
    if (!csrfOk(c, s, body)) return apiError(c, 403, "csrf");
    const result = (state: ConfirmState, status: 200 | 403 | 404 | 409 = 200) =>
      form ? c.redirect(`/action-levels/confirm?result=${state}`, 303) : c.json({ status: state }, status);
    const row = await findConfirmation(c, body?.ref, s);
    if (!row) return result("notfound", 404);
    const now = c.var.deps.now();
    if (answer === "deny") {
      await c.env.DB.prepare("UPDATE action_level_confirmations SET status = 'denied' WHERE token_hash = ? AND status = 'pending'")
        .bind(row.token_hash)
        .run();
      return result("denied");
    }
    const current = await loadDoc(c.env.DB, s.accountId);
    if (current.revision !== row.base_revision) return result("outdated", 409);
    if (row.needs_fresh === 1 && !isFreshSignIn(s, now, FRESH_SIGN_IN_WINDOW_MS)) {
      return form
        ? c.redirect(`/action-levels/confirm?ref=${encodeURIComponent(str(body?.ref) ?? "")}`, 303)
        : apiError(c, 403, "fresh_sign_in_required");
    }
    const ok = await c.env.DB.prepare(
      `UPDATE action_level_confirmations SET status = 'approved', approved_at = ?, fresh_auth_at = ?
        WHERE token_hash = ? AND status = 'pending' AND expires_at > ?`,
    )
      .bind(now, s.freshAuthAt, row.token_hash, now)
      .run();
    return (ok.meta.changes ?? 0) > 0 ? result("approved") : result("notfound", 404);
  });
}

// --- pages -------------------------------------------------------------------

export const actionLevelPageRoutes = new Hono<AppEnv>();

actionLevelPageRoutes.get("/account/action-levels/review", async (c) => {
  const s = c.var.session;
  const self = new URL(c.req.url);
  const selfUrl = self.pathname + self.search;
  if (!s) return c.redirect(`/login?next=${encodeURIComponent(selfUrl)}`, 302);
  const id = c.req.query("id") ?? "";
  const action = shippedAction(id);
  const level = Number(c.req.query("level"));
  const revision = parseRevision(c.req.query("revision"));
  if (!action || isLocked(id) || !Number.isInteger(level) || level < 1 || level > ALWAYS_ASK || revision === null) {
    return c.redirect("/account?al=invalid#action-levels", 302);
  }
  const current = await loadDoc(c.env.DB, s.accountId);
  if (current.revision !== revision) return c.redirect("/account?al=stale#action-levels", 302);
  const proposal = toProposal(current);
  proposal.override = [...proposal.override.filter((o) => o.id !== id), { id, level, shipped_seen: action.level, acknowledged: shippedMatrix().acknowledge }];
  const changes = diff(current, proposal);
  const needsFresh = changes.some((ch) => ch.needsFresh);
  const warnings = changes.some((ch) => ch.loosens) ? warningsFor(id, level) : [];
  return renderPage(
    c,
    ReviewChangePage({
      ...pageProps(c),
      action,
      level,
      revision,
      warnings,
      acknowledgement: shippedMatrix().acknowledge,
      needsFresh,
      fresh: isFreshSignIn(s, c.var.deps.now(), FRESH_SIGN_IN_WINDOW_MS),
      selfUrl,
      freshMinutes: FRESH_MINUTES,
    }),
  );
});

actionLevelPageRoutes.get("/action-levels/confirm", async (c) => {
  const s = c.var.session;
  const self = new URL(c.req.url);
  const selfUrl = self.pathname + self.search;
  if (!s) return c.redirect(`/login?next=${encodeURIComponent(selfUrl)}`, 302);
  const base = { ...pageProps(c), freshMinutes: FRESH_MINUTES };
  const result = c.req.query("result");
  if (result === "approved" || result === "denied" || result === "outdated" || result === "notfound") {
    return renderPage(c, ConfirmDeviceChangePage({ ...base, state: result }));
  }
  const ref = c.req.query("ref");
  const row = await findConfirmation(c, ref, s);
  if (!row) return renderPage(c, ConfirmDeviceChangePage({ ...base, state: "notfound" }), 404);
  const current = await loadDoc(c.env.DB, s.accountId);
  if (current.revision !== row.base_revision) return renderPage(c, ConfirmDeviceChangePage({ ...base, state: "outdated" }));
  const device = await c.env.DB.prepare("SELECT label FROM desktop_devices WHERE account_id = ? AND device_id = ?")
    .bind(s.accountId, row.device_id)
    .first<{ label: string | null }>();
  return renderPage(
    c,
    ConfirmDeviceChangePage({
      ...base,
      state: "pending",
      ref: ref!,
      deviceLabel: device?.label ?? null,
      changes: diff(current, JSON.parse(row.proposed_json) as ProposedDoc),
      needsFresh: row.needs_fresh === 1,
      fresh: isFreshSignIn(s, c.var.deps.now(), FRESH_SIGN_IN_WINDOW_MS),
      selfUrl,
    }),
  );
});
