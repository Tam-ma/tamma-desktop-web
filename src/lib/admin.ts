import type { SessionUser } from "../context";
import type { Env } from "../env";

/**
 * Parse a comma-separated list of admin email addresses into a normalized
 * lowercase Set. Empty or unset values produce an empty set (fail-closed).
 */
export function parseAdminEmails(raw: string | undefined): Set<string> {
  const out = new Set<string>();
  if (!raw) return out;
  for (const part of raw.split(",")) {
    const email = part.trim().toLowerCase();
    if (email.length > 0 && email.includes("@")) {
      out.add(email);
    }
  }
  return out;
}

export function isAdminEmail(env: Pick<Env, "ADMIN_EMAILS">, email: string | null | undefined): boolean {
  if (!email) return false;
  const allow = parseAdminEmails(env.ADMIN_EMAILS);
  if (allow.size === 0) return false;
  return allow.has(email.trim().toLowerCase());
}

export function isAdminSession(env: Pick<Env, "ADMIN_EMAILS">, session: SessionUser | null): boolean {
  return session !== null && isAdminEmail(env, session.email);
}
