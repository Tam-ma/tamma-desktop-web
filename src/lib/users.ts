/**
 * Identity upsert: one user per verified email, one personal account per
 * user. Provider identities link to a user; an identity whose provider
 * asserts the *verified* email links to the existing user with that email.
 */
import type { Db } from "../env";
import { randomId } from "./crypto";

export interface IdentityInput {
  email: string; // normalised, verified by provider / magic link
  provider?: "github" | "google";
  providerUserId?: string;
  displayName?: string | null;
  avatarUrl?: string | null;
}

export async function upsertUser(db: Db, input: IdentityInput, now: number): Promise<{ userId: string; accountId: string }> {
  let userId: string | null = null;

  if (input.provider && input.providerUserId) {
    const linked = await db
      .prepare("SELECT user_id FROM oauth_identities WHERE provider = ? AND provider_user_id = ?")
      .bind(input.provider, input.providerUserId)
      .first<{ user_id: string }>();
    userId = linked?.user_id ?? null;
  }

  if (!userId) {
    await db
      .prepare(
        `INSERT INTO users (id, email, email_verified_at, display_name, avatar_url, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(email) DO NOTHING`,
      )
      .bind(randomId("usr"), input.email, now, input.displayName ?? null, input.avatarUrl ?? null, now, now)
      .run();
    const row = await db.prepare("SELECT id FROM users WHERE email = ?").bind(input.email).first<{ id: string }>();
    if (!row) throw new Error("user upsert failed");
    userId = row.id;
  }

  await db
    .prepare(
      `UPDATE users SET
         email_verified_at = COALESCE(email_verified_at, ?),
         display_name = COALESCE(display_name, ?),
         avatar_url = COALESCE(?, avatar_url),
         updated_at = ?
       WHERE id = ?`,
    )
    .bind(now, input.displayName ?? null, input.avatarUrl ?? null, now, userId)
    .run();

  if (input.provider && input.providerUserId) {
    await db
      .prepare(
        `INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(provider, provider_user_id) DO UPDATE SET email = excluded.email`,
      )
      .bind(input.provider, input.providerUserId, userId, input.email, now)
      .run();
  }

  await db
    .prepare(
      `INSERT INTO accounts (id, owner_user_id, seat_tier, tamma_ai_enabled, created_at, updated_at)
       VALUES (?, ?, 'free', 0, ?, ?) ON CONFLICT(owner_user_id) DO NOTHING`,
    )
    .bind(randomId("acct"), userId, now, now)
    .run();
  const acct = await db.prepare("SELECT id FROM accounts WHERE owner_user_id = ?").bind(userId).first<{ id: string }>();
  if (!acct) throw new Error("account upsert failed");
  return { userId, accountId: acct.id };
}
