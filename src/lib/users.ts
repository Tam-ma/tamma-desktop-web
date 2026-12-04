/**
 * Accounts and their login methods.
 *
 * A person (`users` row, with one personal `accounts` row) signs in with one
 * or more linked login methods (`login_methods`). Identity never depends on
 * a GitHub id, and accounts are never matched or merged by email:
 *
 * - Signing in with a method that is already linked reaches its account.
 * - Signing in with a new method creates a brand-new account, unless its
 *   email already belongs to an account. Then the sign-in is refused; the
 *   person signs in the usual way and links the new method from the account
 *   page. That holds even for an email the provider marks verified.
 * - Linking a method needs the person signed in to the account and the new
 *   method verified in the same browser (OAuth state bound to the session).
 */
import type { Db } from "../env";
import { randomId } from "./crypto";

export type MethodKind = "github" | "oidc" | "google" | "email";

export const METHOD_KINDS: readonly MethodKind[] = ["github", "oidc", "google", "email"];

export const GITHUB_ISSUER = "github.com";
export const GOOGLE_ISSUER = "accounts.google.com";
export const EMAIL_ISSUER = "email";

/** A login method its provider just proved. */
export interface VerifiedMethod {
  kind: MethodKind;
  issuer: string;
  subject: string;
  /** Only an email the provider marks verified; null otherwise. Never used to find an account. */
  email: string | null;
  displayName?: string | null;
  avatarUrl?: string | null;
}

export type SignInResult =
  | { ok: true; userId: string; accountId: string; created: boolean }
  /** `email_in_use`: the email belongs to another account (never merged). `no_email`: a new account needs a verified email. */
  | { ok: false; reason: "email_in_use" | "no_email" | "disabled" };

export type LinkResult = "linked" | "already_linked" | "taken" | "kind_limit";

export interface LoginMethodRow {
  id: string;
  kind: MethodKind;
  issuer: string;
  email: string | null;
  created_at: number;
  last_used_at: number | null;
}

/** Kinds a person may link at most once (one GitHub account, one identity per OIDC issuer). */
const ONE_PER_ACCOUNT: ReadonlySet<MethodKind> = new Set(["github", "oidc", "google"]);

async function findMethod(db: Db, m: VerifiedMethod): Promise<{ user_id: string; disabled_at: number | null } | null> {
  return db
    .prepare("SELECT user_id, disabled_at FROM login_methods WHERE kind = ? AND issuer = ? AND subject = ?")
    .bind(m.kind, m.issuer, m.subject)
    .first<{ user_id: string; disabled_at: number | null }>();
}

async function findMethodOwner(db: Db, m: VerifiedMethod): Promise<string | null> {
  return (await findMethod(db, m))?.user_id ?? null;
}

/** Whether the sign-in service disabled one of this person's identities (account events). */
export async function isUserDisabled(db: Db, userId: string): Promise<boolean> {
  const row = await db.prepare("SELECT 1 AS x FROM login_methods WHERE user_id = ? AND disabled_at IS NOT NULL LIMIT 1").bind(userId).first();
  return row !== null;
}

async function accountOf(db: Db, userId: string): Promise<string | null> {
  const row = await db.prepare("SELECT id FROM accounts WHERE owner_user_id = ?").bind(userId).first<{ id: string }>();
  return row?.id ?? null;
}

async function touchMethod(db: Db, m: VerifiedMethod, now: number): Promise<void> {
  await db
    .prepare("UPDATE login_methods SET last_used_at = ?, email = COALESCE(?, email) WHERE kind = ? AND issuer = ? AND subject = ?")
    .bind(now, m.email, m.kind, m.issuer, m.subject)
    .run();
}

function isUniqueViolation(e: unknown): boolean {
  return e instanceof Error && /UNIQUE constraint failed/i.test(e.message);
}

/** Sign in with a verified method: its linked account, or a brand-new one. Never matches by email. */
export async function signInWithMethod(db: Db, m: VerifiedMethod, now: number): Promise<SignInResult> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const found = await findMethod(db, m);
    const owner = found?.user_id ?? null;
    if (owner) {
      // The service disabled one of this person's identities: no sign-in with any method
      // (GitHub, email, …) until it says otherwise.
      if (await isUserDisabled(db, owner)) return { ok: false, reason: "disabled" };
      const accountId = await accountOf(db, owner);
      if (!accountId) throw new Error("account missing for linked method");
      await touchMethod(db, m, now);
      return { ok: true, userId: owner, accountId, created: false };
    }
    if (!m.email) return { ok: false, reason: "no_email" };
    const taken = await db.prepare("SELECT 1 AS x FROM users WHERE email = ?").bind(m.email).first();
    if (taken) return { ok: false, reason: "email_in_use" };

    const userId = randomId("usr");
    const accountId = randomId("acct");
    try {
      await db.batch([
        db
          .prepare(
            `INSERT INTO users (id, email, email_verified_at, display_name, avatar_url, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(userId, m.email, now, m.displayName ?? null, m.avatarUrl ?? null, now, now),
        db
          .prepare(
            `INSERT INTO accounts (id, owner_user_id, seat_tier, tamma_ai_enabled, created_at, updated_at)
             VALUES (?, ?, 'free', 0, ?, ?)`,
          )
          .bind(accountId, userId, now, now),
        insertMethod(db, userId, m, now),
      ]);
      return { ok: true, userId, accountId, created: true };
    } catch (e) {
      // A concurrent sign-in won the race for this method or email: look again once.
      if (!isUniqueViolation(e) || attempt > 0) throw e;
    }
  }
  throw new Error("sign-in did not settle");
}

function insertMethod(db: Db, userId: string, m: VerifiedMethod, now: number) {
  return db
    .prepare(
      `INSERT INTO login_methods (id, user_id, kind, issuer, subject, email, data_json, verified_at, last_used_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`,
    )
    .bind(randomId("lm"), userId, m.kind, m.issuer, m.subject, m.email, now, now, now);
}

/**
 * Link a method the signed-in person just verified to their own account.
 * A method linked to another account stays there ("taken"); nothing moves.
 */
export async function linkMethod(db: Db, userId: string, m: VerifiedMethod, now: number): Promise<LinkResult> {
  const owner = await findMethodOwner(db, m);
  if (owner === userId) {
    await touchMethod(db, m, now);
    return "already_linked";
  }
  if (owner) return "taken";
  if (ONE_PER_ACCOUNT.has(m.kind)) {
    const same = await db
      .prepare("SELECT 1 AS x FROM login_methods WHERE user_id = ? AND kind = ? AND issuer = ?")
      .bind(userId, m.kind, m.issuer)
      .first();
    if (same) return "kind_limit";
  }
  try {
    await insertMethod(db, userId, m, now).run();
  } catch (e) {
    if (!isUniqueViolation(e)) throw e;
    // Lost a race: to another account (taken), or to a second link of the same kind on
    // this account (the one-per-kind index).
    const mine = (await findMethodOwner(db, m)) === userId;
    if (mine) return "already_linked";
    if (ONE_PER_ACCOUNT.has(m.kind)) {
      const same = await db
        .prepare("SELECT 1 AS x FROM login_methods WHERE user_id = ? AND kind = ? AND issuer = ?")
        .bind(userId, m.kind, m.issuer)
        .first();
      if (same && !(await findMethodOwner(db, m))) return "kind_limit";
    }
    return "taken";
  }
  return "linked";
}

export async function listMethods(db: Db, userId: string): Promise<LoginMethodRow[]> {
  const { results } = await db
    .prepare("SELECT id, kind, issuer, email, created_at, last_used_at FROM login_methods WHERE user_id = ? ORDER BY created_at, id")
    .bind(userId)
    .all<LoginMethodRow>();
  return results;
}

/** Remove one of the person's methods. The last one stays, so the account can always be reached. */
export async function removeMethod(
  db: Db,
  userId: string,
  methodId: string,
): Promise<"removed" | "last" | "disabled" | "not_found"> {
  // One statement, so two removals at once can't both pass the "not the last" check. A
  // method the sign-in service disabled stays: removing it would lift the suspension.
  const res = await db
    .prepare(
      `DELETE FROM login_methods
        WHERE id = ? AND user_id = ? AND disabled_at IS NULL
          AND (SELECT COUNT(*) FROM login_methods WHERE user_id = ?) > 1`,
    )
    .bind(methodId, userId, userId)
    .run();
  if ((res.meta.changes ?? 0) === 1) return "removed";
  const row = await db
    .prepare("SELECT disabled_at FROM login_methods WHERE id = ? AND user_id = ?")
    .bind(methodId, userId)
    .first<{ disabled_at: number | null }>();
  if (!row) return "not_found";
  return row.disabled_at !== null ? "disabled" : "last";
}
