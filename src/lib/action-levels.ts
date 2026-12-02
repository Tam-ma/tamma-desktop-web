/**
 * Action levels v2: the per-account overrides document
 * (`tamma.action-overrides/1`), MCP tool labels and tutorial completion.
 *
 * One document per account; the server is the source of truth. Every write
 * names the revision it was made against and a stale one is refused. Every
 * accepted change to an entry is an audit event with its old and new value.
 *
 * Contract for clients: docs/ACTION-LEVELS.md.
 */
import type { Db } from "../env";
import { SHIPPED_MATRIX } from "./action-matrix.gen";
import { randomId, sha256B64url } from "./crypto";
import { isValidId } from "./validate";

// ---- shipped matrix ---------------------------------------------------------

export interface MatrixAction {
  id: string;
  level: number;
  group: string;
  flags: string[];
  about: string;
  locked?: boolean;
}

export interface ShippedMatrix {
  schema: string;
  version: number;
  acknowledge: string;
  locked: string[];
  actions: MatrixAction[];
}

export const DOC_SCHEMA = "tamma.action-overrides/1";
export const ALWAYS_ASK = 101;
export const MIN_LEVEL = 1;
export const MAX_LEVEL = 101;
/** How recent a sign-in must be to make an always-ask action automatic (owner answer v2-9). */
export const FRESH_SIGN_IN_WINDOW_MS = 10 * 60 * 1000;
const MAX_ENTRIES = 1000;
/** Largest device request body (PUT and confirmations send the whole document; 1000 entries of each kind fit). */
export const MAX_DOC_BODY_BYTES = 1024 * 1024;
const MAX_TEXT = 200;

const actionsById = new Map(SHIPPED_MATRIX.actions.map((a) => [a.id, a]));
const LOCKED = new Set(SHIPPED_MATRIX.locked);

export function shippedAction(id: string): MatrixAction | undefined {
  return actionsById.get(id);
}

export function isLocked(id: string): boolean {
  return LOCKED.has(id);
}

export function shippedMatrix(): ShippedMatrix {
  return SHIPPED_MATRIX;
}

// ---- document ---------------------------------------------------------------

export type SetOn = "web" | "desktop";
export type McpLabel = "reads" | "changes" | "deletes";
const LABEL_RANK: Record<McpLabel, number> = { reads: 1, changes: 2, deletes: 3 };

export interface OverrideEntry {
  id: string;
  level: number;
  shipped_seen: number;
  acknowledged?: string;
  set_at: string;
  set_on: SetOn;
}

export interface McpLabelEntry {
  server: string;
  tool: string;
  /** Hash of the tool's name, description and input schema; part of the key (a changed tool loses its label). */
  pin: string;
  label: McpLabel;
  set_at: string;
  set_on: SetOn;
}

/** Tutorial completion (decision 19, §13). */
export interface TutorialRecord {
  version: number;
  /** Screen 2: "I understand AI can make mistakes and I am responsible for what I automate." */
  tick_ai_mistakes: true;
  /** Screen 5: "I understand that at 75 Tamma pushes, opens pull requests, comments and deploys to QA without asking me." */
  tick_default_level: true;
  /** Screen 12: "Turn automation on at this level." */
  tick_turn_on: true;
  /** Screen 11: the starting level chosen, 0–100. */
  chosen_level: number;
  completed_at: string;
  set_on: SetOn;
}

export interface ActionLevelsDoc {
  schema: typeof DOC_SCHEMA;
  account: string;
  revision: number;
  matrix_version: number;
  override: OverrideEntry[];
  mcp_label: McpLabelEntry[];
  tutorial: TutorialRecord | null;
  updated_at: string | null;
}

/** What a client sends: entries without the server-owned `set_at` / `set_on`. */
export interface ProposedDoc {
  matrix_version: number;
  override: Array<{ id: string; level: number; shipped_seen?: number; acknowledged?: string }>;
  mcp_label: Array<{ server: string; tool: string; pin: string; label: McpLabel }>;
  tutorial: Omit<TutorialRecord, "completed_at" | "set_on"> | null;
}

export type ValidationError =
  | { error: "invalid_document"; detail: string }
  | { error: "locked_action"; id: string }
  | { error: "invalid_level"; id: string }
  | { error: "duplicate_entry"; id: string }
  | { error: "acknowledgement_required"; id: string }
  | { error: "invalid_mcp_label"; detail: string }
  | { error: "invalid_tutorial"; detail: string };

function isInt(v: unknown, min: number, max: number): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;
}

function isText(v: unknown, max = MAX_TEXT): v is string {
  if (typeof v !== "string" || v.length === 0 || v.length > max) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

/** `always-ask-warning/<n>` with n at least the version this server ships. */
export function isAcceptedAcknowledgement(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const prefix = "always-ask-warning/";
  const ours = Number(SHIPPED_MATRIX.acknowledge.slice(prefix.length));
  if (!v.startsWith(prefix)) return false;
  const tail = v.slice(prefix.length);
  if (tail.length === 0 || tail.length > 6 || ![...tail].every((ch) => ch >= "0" && ch <= "9")) return false;
  return Number(tail) >= ours;
}

/**
 * The strictest shipped level known for an id: this server's matrix, or the
 * level the client says it saw (a newer matrix), or always-ask if neither.
 */
function strictShipped(id: string, shippedSeen: number | undefined): number {
  const ours = actionsById.get(id)?.level;
  if (ours === undefined && shippedSeen === undefined) return ALWAYS_ASK;
  return Math.max(ours ?? 0, shippedSeen ?? 0);
}

/**
 * Parse and check a proposed document. `current` lets an unchanged entry skip
 * the acknowledgement check (its shipped level may have moved since; such an
 * entry is suspended by clients, not re-validated here).
 */
export function validateProposal(raw: unknown, current: ActionLevelsDoc | null): { ok: true; doc: ProposedDoc } | { ok: false; err: ValidationError } {
  const bad = (detail: string) => ({ ok: false as const, err: { error: "invalid_document" as const, detail } });
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return bad("document must be an object");
  const r = raw as Record<string, unknown>;
  if (r.schema !== undefined && r.schema !== DOC_SCHEMA) return bad("unknown schema");
  if (!isInt(r.matrix_version, 1, 1_000_000)) return bad("matrix_version must be a positive integer");
  const overrides = r.override ?? [];
  const labels = r.mcp_label ?? [];
  if (!Array.isArray(overrides) || overrides.length > MAX_ENTRIES) return bad("override must be a list");
  if (!Array.isArray(labels) || labels.length > MAX_ENTRIES) return bad("mcp_label must be a list");

  const currentById = new Map((current?.override ?? []).map((o) => [o.id, o]));
  const out: ProposedDoc = { matrix_version: r.matrix_version, override: [], mcp_label: [], tutorial: null };
  const seen = new Set<string>();
  for (const item of overrides) {
    if (item === null || typeof item !== "object") return bad("override entry must be an object");
    const o = item as Record<string, unknown>;
    if (!isValidId(o.id)) return bad("override id is not a valid action id");
    const id = o.id;
    // R4: the server refuses any document that names a locked action.
    if (LOCKED.has(id)) return { ok: false, err: { error: "locked_action", id } };
    if (seen.has(id)) return { ok: false, err: { error: "duplicate_entry", id } };
    seen.add(id);
    if (!isInt(o.level, MIN_LEVEL, MAX_LEVEL)) return { ok: false, err: { error: "invalid_level", id } };
    if (o.shipped_seen !== undefined && !isInt(o.shipped_seen, MIN_LEVEL, MAX_LEVEL)) {
      return { ok: false, err: { error: "invalid_level", id } };
    }
    if (o.acknowledged !== undefined && !isText(o.acknowledged, 64)) return bad("acknowledged must be text");
    const entry: ProposedDoc["override"][number] = { id, level: o.level };
    if (o.shipped_seen !== undefined) entry.shipped_seen = o.shipped_seen as number;
    if (o.acknowledged !== undefined) entry.acknowledged = o.acknowledged as string;
    const prev = currentById.get(id);
    const unchanged = prev !== undefined && prev.level === entry.level && prev.acknowledged === entry.acknowledged;
    if (!unchanged && strictShipped(id, entry.shipped_seen) === ALWAYS_ASK && entry.level < ALWAYS_ASK) {
      if (!isAcceptedAcknowledgement(entry.acknowledged)) return { ok: false, err: { error: "acknowledgement_required", id } };
    }
    out.override.push(entry);
  }

  const seenLabels = new Set<string>();
  for (const item of labels) {
    if (item === null || typeof item !== "object") return { ok: false, err: { error: "invalid_mcp_label", detail: "entry must be an object" } };
    const l = item as Record<string, unknown>;
    if (!isText(l.server) || !isText(l.tool)) return { ok: false, err: { error: "invalid_mcp_label", detail: "server and tool are required" } };
    // The matrix keys a label on server identity + tool name + pin hash, so the pin is required.
    if (!isText(l.pin, 128)) return { ok: false, err: { error: "invalid_mcp_label", detail: "pin is required" } };
    if (l.label !== "reads" && l.label !== "changes" && l.label !== "deletes") {
      return { ok: false, err: { error: "invalid_mcp_label", detail: "label must be reads, changes or deletes" } };
    }
    const key = labelKey(l.server, l.tool, l.pin);
    if (seenLabels.has(key)) return { ok: false, err: { error: "duplicate_entry", id: key } };
    seenLabels.add(key);
    out.mcp_label.push({ server: l.server, tool: l.tool, pin: l.pin, label: l.label });
  }

  if (r.tutorial !== undefined && r.tutorial !== null) {
    const t = r.tutorial as Record<string, unknown>;
    const badT = (detail: string) => ({ ok: false as const, err: { error: "invalid_tutorial" as const, detail } });
    if (typeof t !== "object" || Array.isArray(t)) return badT("tutorial must be an object");
    if (!isInt(t.version, 1, 1_000_000)) return badT("version must be a positive integer");
    if (t.tick_ai_mistakes !== true || t.tick_default_level !== true || t.tick_turn_on !== true) {
      return badT("the ticks on screens 2, 5 and 12 are all required");
    }
    if (!isInt(t.chosen_level, 0, 100)) return badT("chosen_level must be 0 to 100");
    out.tutorial = { version: t.version, tick_ai_mistakes: true, tick_default_level: true, tick_turn_on: true, chosen_level: t.chosen_level };
  }
  return { ok: true, doc: out };
}

/**
 * The key of an MCP label: server identity + tool name + pin hash (matrix
 * `[mcp.labels].key`). Encoded as a JSON array so no server or tool name can
 * collide with another (both may contain "/").
 */
export function labelKey(server: string, tool: string, pin: string): string {
  return JSON.stringify([server, tool, pin]);
}

// ---- diff -------------------------------------------------------------------

export interface Change {
  kind: "override" | "mcp_label" | "tutorial";
  subject: string;
  old: string | null;
  new: string | null;
  /** Makes something more automatic (a lower effective level, a looser label, or turning automation on). */
  loosens: boolean;
  /** Lowers an always-ask (or unknown) action below always-ask: needs a fresh sign-in. */
  needsFresh: boolean;
  /** Set for `mcp_label` changes. */
  tool?: { server: string; tool: string; pin: string };
}

/**
 * The level that applies for an id given one override entry, as far as this
 * server can tell. An override that lowers a known always-ask action without
 * the accepted warning is suspended (§10) and counts as always-ask.
 *
 * For an id this server's matrix doesn't know, a client's `shipped_seen` is
 * never trusted. Its shipped level is taken at the worst case for the
 * direction being judged: `missing` is what "no override" means here. Before
 * a change it is always-ask (adding an override can only lower it); after a
 * change it is the lowest level (removing an override may drop the action to
 * any shipped level).
 */
function effective(id: string, o: { level: number; acknowledged?: string } | undefined, missing: number): number {
  const known = actionsById.get(id);
  if (!known) return o ? o.level : missing;
  if (!o) return known.level;
  if (known.level === ALWAYS_ASK && o.level < ALWAYS_ASK && !isAcceptedAcknowledgement(o.acknowledged)) return ALWAYS_ASK;
  return o.level;
}

export function diff(current: ActionLevelsDoc, next: ProposedDoc): Change[] {
  const changes: Change[] = [];
  const cur = new Map(current.override.map((o) => [o.id, o]));
  const nxt = new Map(next.override.map((o) => [o.id, o]));
  const ids = [...new Set([...cur.keys(), ...nxt.keys()])].sort();
  for (const id of ids) {
    const a = cur.get(id);
    const b = nxt.get(id);
    if (a && b && a.level === b.level && a.acknowledged === b.acknowledged) continue;
    const before = effective(id, a, ALWAYS_ASK);
    const after = effective(id, b, MIN_LEVEL);
    const known = actionsById.get(id);
    const alwaysAskAction = !known || known.level === ALWAYS_ASK;
    changes.push({
      kind: "override",
      subject: id,
      old: a ? String(a.level) : null,
      new: b ? String(b.level) : null,
      loosens: after < before,
      // Any lowering of an always-ask (or unknown) action that leaves it
      // automatic, not only the first step off always-ask (owner answer v2-9).
      needsFresh: alwaysAskAction && after < before && after < ALWAYS_ASK,
    });
  }

  // A label is keyed on server + tool + pin; a different pin is a different
  // tool. No label means unclassified, which is the strictest.
  const curL = new Map(current.mcp_label.map((l) => [labelKey(l.server, l.tool, l.pin), l]));
  const nxtL = new Map(next.mcp_label.map((l) => [labelKey(l.server, l.tool, l.pin), l]));
  for (const key of [...new Set([...curL.keys(), ...nxtL.keys()])].sort()) {
    const a = curL.get(key);
    const b = nxtL.get(key);
    if (a && b && a.label === b.label) continue;
    const before = a ? LABEL_RANK[a.label] : Number.POSITIVE_INFINITY;
    const after = b ? LABEL_RANK[b.label] : Number.POSITIVE_INFINITY;
    const t = (a ?? b)!;
    changes.push({
      kind: "mcp_label",
      subject: key,
      old: a?.label ?? null,
      new: b?.label ?? null,
      loosens: after < before,
      needsFresh: false,
      tool: { server: t.server, tool: t.tool, pin: t.pin },
    });
  }

  const ta = current.tutorial;
  const tb = next.tutorial;
  const tutorialSame =
    (ta === null && tb === null) ||
    (ta !== null && tb !== null && ta.version === tb.version && ta.chosen_level === tb.chosen_level);
  if (!tutorialSame) {
    changes.push({
      kind: "tutorial",
      subject: "tutorial",
      old: ta ? `v${ta.version} at ${ta.chosen_level}` : null,
      new: tb ? `v${tb.version} at ${tb.chosen_level}` : null,
      // Finishing the tutorial turns automation on, so recording it loosens.
      loosens: tb !== null,
      needsFresh: false,
    });
  }
  return changes;
}

// ---- warnings (§10) ---------------------------------------------------------

export type WarningKind = "always_ask" | "big_drop" | "sensitive";

/** The warnings a client must show, with a second confirmation, before saving this level. */
export function warningsFor(id: string, level: number): WarningKind[] {
  const a = actionsById.get(id);
  if (!a) return [];
  const out: WarningKind[] = [];
  if (a.level === ALWAYS_ASK && level < ALWAYS_ASK) out.push("always_ask");
  // The always-ask warning already says it; "N levels below always-ask" adds nothing.
  else if (level <= a.level - 20) out.push("big_drop");
  if (level < a.level && (a.flags.includes("secret") || a.flags.includes("destructive"))) out.push("sensitive");
  return out;
}

// ---- fingerprint ------------------------------------------------------------

/** A hash of exactly what is being changed, so a confirmation cannot be reused for a different change. */
export async function fingerprint(baseRevision: number, p: ProposedDoc): Promise<string> {
  const canonical = {
    base_revision: baseRevision,
    matrix_version: p.matrix_version,
    override: [...p.override]
      .sort((a, b) => (a.id < b.id ? -1 : 1))
      .map((o) => [o.id, o.level, o.shipped_seen ?? null, o.acknowledged ?? null]),
    mcp_label: [...p.mcp_label]
      .sort((a, b) => (labelKey(a.server, a.tool, a.pin) < labelKey(b.server, b.tool, b.pin) ? -1 : 1))
      .map((l) => [l.server, l.tool, l.pin, l.label]),
    tutorial: p.tutorial ? [p.tutorial.version, p.tutorial.chosen_level] : null,
  };
  return sha256B64url(JSON.stringify(canonical));
}

// ---- storage ----------------------------------------------------------------

interface DocRow {
  revision: number;
  matrix_version: number;
  overrides_json: string;
  mcp_labels_json: string;
  tutorial_json: string | null;
  updated_at: number;
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

export function emptyDoc(accountId: string): ActionLevelsDoc {
  return { schema: DOC_SCHEMA, account: accountId, revision: 0, matrix_version: 0, override: [], mcp_label: [], tutorial: null, updated_at: null };
}

export async function loadDoc(db: Db, accountId: string): Promise<ActionLevelsDoc> {
  const row = await db
    .prepare("SELECT revision, matrix_version, overrides_json, mcp_labels_json, tutorial_json, updated_at FROM action_level_docs WHERE account_id = ?")
    .bind(accountId)
    .first<DocRow>();
  if (!row) return emptyDoc(accountId);
  return {
    schema: DOC_SCHEMA,
    account: accountId,
    revision: row.revision,
    matrix_version: row.matrix_version,
    override: JSON.parse(row.overrides_json) as OverrideEntry[],
    mcp_label: JSON.parse(row.mcp_labels_json) as McpLabelEntry[],
    tutorial: row.tutorial_json ? (JSON.parse(row.tutorial_json) as TutorialRecord) : null,
    updated_at: row.revision === 0 ? null : iso(row.updated_at),
  };
}

/** Merge a proposal onto the current document: unchanged entries keep their history fields. */
export function materialize(current: ActionLevelsDoc, p: ProposedDoc, setOn: SetOn, nowMs: number): ActionLevelsDoc {
  const at = iso(nowMs);
  const cur = new Map(current.override.map((o) => [o.id, o]));
  const curL = new Map(current.mcp_label.map((l) => [labelKey(l.server, l.tool, l.pin), l]));
  const override = p.override.map((o): OverrideEntry => {
    const prev = cur.get(o.id);
    if (prev && prev.level === o.level && prev.acknowledged === o.acknowledged) return prev;
    const entry: OverrideEntry = {
      id: o.id,
      level: o.level,
      shipped_seen: o.shipped_seen ?? actionsById.get(o.id)?.level ?? ALWAYS_ASK,
      set_at: at,
      set_on: setOn,
    };
    if (o.acknowledged !== undefined) entry.acknowledged = o.acknowledged;
    return entry;
  });
  const mcp_label = p.mcp_label.map((l): McpLabelEntry => {
    const prev = curL.get(labelKey(l.server, l.tool, l.pin));
    if (prev && prev.label === l.label) return prev;
    return { ...l, set_at: at, set_on: setOn };
  });
  let tutorial: TutorialRecord | null = null;
  if (p.tutorial) {
    const prev = current.tutorial;
    tutorial =
      prev && prev.version === p.tutorial.version && prev.chosen_level === p.tutorial.chosen_level
        ? prev
        : { ...p.tutorial, completed_at: at, set_on: setOn };
  }
  return {
    schema: DOC_SCHEMA,
    account: current.account,
    revision: current.revision + 1,
    matrix_version: p.matrix_version,
    override,
    mcp_label,
    tutorial,
    updated_at: at,
  };
}

export interface WriteContext {
  db: Db;
  accountId: string;
  userId: string;
  setOn: SetOn;
  deviceId: string | null;
  freshAuth: boolean;
  nowMs: number;
  /** Extra statement to run only if this write wins (e.g. mark a confirmation used). Receives this write's id. */
  onWin?: (writeId: string) => ReturnType<Db["prepare"]>;
}

/**
 * Atomically apply a validated proposal made against `current.revision`.
 * Returns the stored document, or null if another write got there first.
 */
export async function applyProposal(ctx: WriteContext, current: ActionLevelsDoc, p: ProposedDoc, changes: Change[]): Promise<ActionLevelsDoc | null> {
  const next = materialize(current, p, ctx.setOn, ctx.nowMs);
  const writeId = randomId("alw");
  const { db } = ctx;
  const won = "EXISTS (SELECT 1 FROM action_level_docs WHERE account_id = ? AND write_id = ?)";
  const stmts = [
    db
      .prepare("INSERT INTO action_level_docs (account_id, revision, updated_at) VALUES (?, 0, ?) ON CONFLICT(account_id) DO NOTHING")
      .bind(ctx.accountId, ctx.nowMs),
    db
      .prepare(
        `UPDATE action_level_docs
            SET revision = ?, matrix_version = ?, overrides_json = ?, mcp_labels_json = ?, tutorial_json = ?,
                write_id = ?, updated_at = ?, updated_by = ?, updated_on = ?
          WHERE account_id = ? AND revision = ?`,
      )
      .bind(
        next.revision,
        next.matrix_version,
        JSON.stringify(next.override),
        JSON.stringify(next.mcp_label),
        next.tutorial ? JSON.stringify(next.tutorial) : null,
        writeId,
        ctx.nowMs,
        ctx.userId,
        ctx.setOn,
        ctx.accountId,
        current.revision,
      ),
    ...changes.map((ch) =>
      db
        .prepare(
          `INSERT INTO action_level_events
             (id, account_id, user_id, revision, kind, subject, old_value, new_value, set_on, device_id, fresh_auth, created_at)
           SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ${won}`,
        )
        .bind(
          randomId("ale"),
          ctx.accountId,
          ctx.userId,
          next.revision,
          ch.kind,
          ch.subject,
          ch.old,
          ch.new,
          ctx.setOn,
          ctx.deviceId,
          ctx.freshAuth ? 1 : 0,
          ctx.nowMs,
          ctx.accountId,
          writeId,
        ),
    ),
    ...(ctx.onWin ? [ctx.onWin(writeId)] : []),
  ];
  // Success is decided inside the batch: the conditional UPDATE changed one
  // row only if the revision still matched. Reading the row again afterwards
  // could see a later writer and report this committed write as stale.
  const results = await db.batch(stmts);
  return (results[1]?.meta?.changes ?? 0) === 1 ? next : null;
}

/** Turn a stored document back into a proposal (for single-entry edits on the web). */
export function toProposal(doc: ActionLevelsDoc): ProposedDoc {
  return {
    matrix_version: SHIPPED_MATRIX.version,
    override: doc.override.map((o) => {
      const e: ProposedDoc["override"][number] = { id: o.id, level: o.level, shipped_seen: o.shipped_seen };
      if (o.acknowledged !== undefined) e.acknowledged = o.acknowledged;
      return e;
    }),
    mcp_label: doc.mcp_label.map((l) => ({ server: l.server, tool: l.tool, pin: l.pin, label: l.label })),
    tutorial: doc.tutorial
      ? {
          version: doc.tutorial.version,
          tick_ai_mistakes: true,
          tick_default_level: true,
          tick_turn_on: true,
          chosen_level: doc.tutorial.chosen_level,
        }
      : null,
  };
}
