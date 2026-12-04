import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";

const dir = new URL("../migrations/", import.meta.url);
const files = readdirSync(dir).filter((n) => n.endsWith(".sql")).sort();
const run = (db: DatabaseSync, names: string[]) => names.forEach((f) => db.exec(readFileSync(new URL(f, dir), "utf8")));

describe("migration 0005: login methods", () => {
  it("turns existing GitHub/Google identities into linked methods and keeps email-link users on email", () => {
    const db = new DatabaseSync(":memory:");
    db.exec("PRAGMA foreign_keys = ON;");
    const before = files.filter((f) => f < "0005");
    run(db, before);
    db.exec(`
      INSERT INTO users (id, email, email_verified_at, created_at, updated_at) VALUES
        ('usr_gh', 'gh@example.com', 10, 1, 1), ('usr_mail', 'mail@example.com', 20, 2, 2), ('usr_both', 'both@example.com', NULL, 3, 3);
      INSERT INTO accounts (id, owner_user_id, created_at, updated_at) VALUES ('acct_gh', 'usr_gh', 1, 1), ('acct_mail', 'usr_mail', 2, 2), ('acct_both', 'usr_both', 3, 3);
      INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at) VALUES
        ('github', '42', 'usr_gh', 'gh@example.com', 5), ('github', '43', 'usr_both', 'both@example.com', 6), ('google', 'g-1', 'usr_both', 'both@example.com', 7);
      INSERT INTO sessions (id_hash, user_id, account_id, csrf_token, expires_at, created_at) VALUES ('s1', 'usr_gh', 'acct_gh', 'c', 99, 1);
      INSERT INTO oauth_states (state_hash, provider, code_verifier, expires_at) VALUES ('st', 'github', 'v', 99);
    `);
    run(db, files.filter((f) => f.startsWith("0005")));
    const rows = db.prepare("SELECT user_id, kind, issuer, subject, email FROM login_methods ORDER BY user_id, kind").all();
    expect(rows.map((r) => ({ ...r }))).toEqual([
      { user_id: "usr_both", kind: "github", issuer: "github.com", subject: "43", email: "both@example.com" },
      { user_id: "usr_both", kind: "google", issuer: "accounts.google.com", subject: "g-1", email: "both@example.com" },
      { user_id: "usr_gh", kind: "github", issuer: "github.com", subject: "42", email: "gh@example.com" },
      { user_id: "usr_mail", kind: "email", issuer: "email", subject: "mail@example.com", email: "mail@example.com" },
    ]);
    // Ids look like the app's own: lm_ + 32 hex.
    for (const r of db.prepare("SELECT id FROM login_methods").all() as Array<{ id: string }>) expect(r.id).toMatch(/^lm_[0-9a-f]{32}$/);
    // Existing sessions keep working; old tables are gone; in-flight OAuth states restart.
    expect(db.prepare("SELECT user_id FROM sessions").get()).toEqual(expect.objectContaining({ user_id: "usr_gh" }));
    const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((t) => t.name);
    expect(tables).not.toContain("oauth_identities");
    expect(db.prepare("SELECT COUNT(*) AS n FROM oauth_states").get()).toEqual(expect.objectContaining({ n: 0 }));
    // Kinds are closed; one identity per (kind, issuer, subject).
    expect(() => db.exec("INSERT INTO login_methods (id, user_id, kind, issuer, subject, verified_at, created_at) VALUES ('x', 'usr_gh', 'saml', 'i', 's', 1, 1)")).toThrow();
    expect(() => db.exec("INSERT INTO login_methods (id, user_id, kind, issuer, subject, verified_at, created_at) VALUES ('y', 'usr_mail', 'github', 'github.com', '42', 1, 1)")).toThrow();
    // Deleting a user removes their methods.
    db.exec("DELETE FROM users WHERE id = 'usr_both'");
    expect(db.prepare("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = 'usr_both'").get()).toEqual(expect.objectContaining({ n: 0 }));
  });
});

describe("migration 0007: account events and one sign-in per kind", () => {
  it("keeps an account's extra GitHub identity from before (marked), and refuses any new second one", () => {
    const db = new DatabaseSync(":memory:");
    db.exec("PRAGMA foreign_keys = ON;");
    run(db, files.filter((f) => f < "0005"));
    // Accounts used to be joined by email, so one user could hold two GitHub identities.
    db.exec(`
      INSERT INTO users (id, email, email_verified_at, created_at, updated_at) VALUES ('usr_two', 'two@example.com', 1, 1, 1);
      INSERT INTO accounts (id, owner_user_id, created_at, updated_at) VALUES ('acct_two', 'usr_two', 1, 1);
      INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at) VALUES
        ('github', '1', 'usr_two', 'two@example.com', 5), ('github', '2', 'usr_two', 'two@example.com', 6);
      INSERT INTO erasure_jobs (id, tenant_id, seat_id, device_ids, created_at, updated_at) VALUES ('job_old', 't', 's', '[]', 1, 1);
    `);
    run(db, files.filter((f) => f >= "0005" && f <= "0007_oidc_account_events.sql"));
    const rows = db.prepare("SELECT subject, legacy_extra FROM login_methods WHERE user_id = 'usr_two' ORDER BY subject").all();
    expect(rows.map((r) => ({ ...r }))).toEqual([
      { subject: "1", legacy_extra: null },
      { subject: "2", legacy_extra: 1 },
    ]);
    // A third GitHub identity for the same account is refused by the database.
    expect(() =>
      db.exec("INSERT INTO login_methods (id, user_id, kind, issuer, subject, verified_at, created_at) VALUES ('x', 'usr_two', 'github', 'github.com', '3', 1, 9)"),
    ).toThrow(/UNIQUE/);
    // Email sign-ins are not limited; existing erasure jobs keep erasing the seat.
    expect(db.prepare("SELECT erase_seat FROM erasure_jobs WHERE id = 'job_old'").get()).toEqual(expect.objectContaining({ erase_seat: 1 }));
  });
});
