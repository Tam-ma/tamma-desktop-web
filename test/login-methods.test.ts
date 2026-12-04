import { beforeEach, describe, expect, it } from "vitest";
import { OAUTH_STATE_COOKIE } from "../src/routes/auth";
import { SESSION_COOKIE } from "../src/lib/session";
import { linkMethod, removeMethod } from "../src/lib/users";
import { CookieJar, createHarness, json, type Harness } from "./helpers/harness";

function mockGithub(h: Harness, opts: { id?: number; email?: string; verified?: boolean } = {}) {
  h.mock
    .on("https://github.com/login/oauth/access_token", () => json({ access_token: "gho_test", token_type: "bearer" }))
    .on("https://api.github.com/user/emails", () => json([{ email: opts.email ?? "octo@example.com", primary: true, verified: opts.verified ?? true }]))
    .on("https://api.github.com/user", () => json({ id: opts.id ?? 4242, login: "octo", name: "Octo" }));
}

/** Start linking from a signed-in session; returns the provider state. */
async function startLink(h: Harness, jar: CookieJar, csrf: string, provider = "github") {
  const res = await h.postForm(`/auth/${provider}/link`, { csrf_token: csrf }, { jar });
  expect(res.status).toBe(302);
  return new URL(res.headers.get("location")!).searchParams.get("state")!;
}

async function githubSignIn(h: Harness, jar = new CookieJar()) {
  const start = await h.request("/auth/github/start", { jar });
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const res = await h.request(`/auth/github/callback?code=c&state=${state}`, { jar });
  return { res, jar };
}

const methodsOf = (h: Harness, userId: string) =>
  h.db.raw.prepare("SELECT kind, subject FROM login_methods WHERE user_id = ? ORDER BY kind").all(userId) as Array<{ kind: string; subject: string }>;

describe("no account merging by email", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  it("refuses a GitHub sign-in whose verified email already has an account, and links nothing", async () => {
    const existing = await h.login("octo@example.com");
    mockGithub(h);
    const { res, jar } = await githubSignIn(h);
    expect(res.status).toBe(403);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(methodsOf(h, existing.userId)).toEqual([{ kind: "email", subject: "octo@example.com" }]);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
  });

  it("refuses an email-link sign-in to an account that signs in with GitHub", async () => {
    mockGithub(h);
    await githubSignIn(h);
    await h.postJson("/auth/magic-link/start", { email: "octo@example.com" });
    const link = new URL(h.email.sent.at(-1)!.link);
    const jar = new CookieJar();
    const res = await h.request(link.pathname + link.search, { jar });
    expect(res.status).toBe(403);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'email'")).toBeUndefined();
  });

  it("gives a new GitHub identity a brand-new account, keyed by the GitHub id, not the email", async () => {
    mockGithub(h);
    const first = await githubSignIn(h);
    expect(first.res.status).toBe(302);
    const userId = h.db.get<{ id: string }>("SELECT id FROM users")!.id;
    // Same GitHub id, changed email: same account, no new user.
    h.mock.on("https://api.github.com/user/emails", () => json([{ email: "new@example.com", primary: true, verified: true }]));
    const again = await githubSignIn(h);
    expect(again.res.status).toBe(302);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM sessions ORDER BY created_at DESC LIMIT 1")!.user_id).toBe(userId);
  });

  it("an unverified GitHub email can't start an account", async () => {
    mockGithub(h, { verified: false });
    const { res } = await githubSignIn(h);
    expect(res.status).toBe(400);
    expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
  });
});

describe("linking GitHub to a signed-in account", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  it("links after the signed-in person verifies GitHub, then GitHub signs in to the same account", async () => {
    const me = await h.login("dev@example.com");
    mockGithub(h, { email: "someone-else@example.com" });
    const state = await startLink(h, me.jar, me.csrf);
    expect(h.db.get<{ link_user_id: string }>("SELECT link_user_id FROM oauth_states")!.link_user_id).toBe(me.userId);
    const cb = await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    expect(cb.status).toBe(302);
    expect(cb.headers.get("location")).toBe("/account?methods=linked#sign-in-methods");
    expect(methodsOf(h, me.userId)).toEqual([
      { kind: "email", subject: "dev@example.com" },
      { kind: "github", subject: "4242" },
    ]);
    // The account email is not changed by linking.
    expect(h.db.get<{ email: string }>("SELECT email FROM users WHERE id = ?", me.userId)!.email).toBe("dev@example.com");

    const { res } = await githubSignIn(h);
    expect(res.status).toBe(302);
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM sessions ORDER BY created_at DESC LIMIT 1")!.user_id).toBe(me.userId);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
  });

  it("links a GitHub account with no verified email (the email isn't needed to link)", async () => {
    const me = await h.login();
    mockGithub(h, { verified: false });
    const state = await startLink(h, me.jar, me.csrf);
    const cb = await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    expect(cb.headers.get("location")).toBe("/account?methods=linked#sign-in-methods");
    expect(h.db.get<{ email: string | null }>("SELECT email FROM login_methods WHERE kind = 'github'")!.email).toBeNull();
  });

  it("needs a session and the CSRF token to start; GET can't link", async () => {
    const me = await h.login();
    expect((await h.postForm("/auth/github/link", {}, { jar: me.jar })).status).toBe(403);
    const anon = await h.postForm("/auth/github/link", { csrf_token: me.csrf });
    expect(anon.status).toBe(303);
    expect(anon.headers.get("location")).toBe("/login?next=%2Faccount");
    expect((await h.request("/auth/github/link", { jar: me.jar })).status).toBe(404);
    expect(h.db.get("SELECT 1 FROM oauth_states")).toBeUndefined();
  });

  it("links nothing if the person signed out or another account is signed in before the callback", async () => {
    const me = await h.login("a@example.com");
    mockGithub(h);
    const state = await startLink(h, me.jar, me.csrf);
    // Another account signs in in this browser before GitHub returns.
    const other = await h.login("b@example.com");
    const jar = new CookieJar();
    jar.set(SESSION_COOKIE, other.jar.get(SESSION_COOKIE)!);
    jar.set(OAUTH_STATE_COOKIE, me.jar.get(OAUTH_STATE_COOKIE)!);
    const res = await h.request(`/auth/github/callback?code=c&state=${state}`, { jar });
    expect(res.status).toBe(403);
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'github'")).toBeUndefined();

    // Signed out: also refused.
    h.clock.now += 1000;
    const me2 = await h.login("a@example.com");
    const state2 = await startLink(h, me2.jar, me2.csrf);
    const jar2 = new CookieJar();
    jar2.set(OAUTH_STATE_COOKIE, me2.jar.get(OAUTH_STATE_COOKIE)!);
    expect((await h.request(`/auth/github/callback?code=c&state=${state2}`, { jar: jar2 })).status).toBe(403);
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'github'")).toBeUndefined();
  });

  it("never moves a GitHub identity that belongs to another account", async () => {
    mockGithub(h);
    await githubSignIn(h);
    const owner = h.db.get<{ user_id: string }>("SELECT user_id FROM login_methods WHERE kind = 'github'")!.user_id;
    const me = await h.login("dev@example.com");
    const state = await startLink(h, me.jar, me.csrf);
    const cb = await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    expect(cb.headers.get("location")).toBe("/account?methods=taken#sign-in-methods");
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM login_methods WHERE kind = 'github'")!.user_id).toBe(owner);
    expect(methodsOf(h, me.userId)).toEqual([{ kind: "email", subject: "dev@example.com" }]);
  });

  it("allows one GitHub account per Tamma account", async () => {
    const me = await h.login();
    mockGithub(h, { id: 1 });
    let state = await startLink(h, me.jar, me.csrf);
    await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    mockGithub(h, { id: 2 });
    state = await startLink(h, me.jar, me.csrf);
    const cb = await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    expect(cb.headers.get("location")).toBe("/account?methods=limit#sign-in-methods");
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM login_methods WHERE kind = 'github'")!.n).toBe(1);
  });
});

describe("removing a login method", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  async function linkedAccount() {
    const me = await h.login();
    mockGithub(h);
    const state = await startLink(h, me.jar, me.csrf);
    await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    const ids = Object.fromEntries(
      (h.db.raw.prepare("SELECT id, kind FROM login_methods WHERE user_id = ?").all(me.userId) as Array<{ id: string; kind: string }>).map((r) => [r.kind, r.id]),
    );
    return { ...me, ids };
  }

  it("removes a method with CSRF and a fresh sign-in, but never the last one", async () => {
    const me = await linkedAccount();
    expect((await h.postJson(`/api/v1/account/login-methods/${me.ids.github}/remove`, {}, { jar: me.jar })).status).toBe(403);
    const ok = await h.postJson(`/api/v1/account/login-methods/${me.ids.github}/remove`, {}, { jar: me.jar, csrf: me.csrf });
    expect(ok.status).toBe(200);
    const last = await h.postJson(`/api/v1/account/login-methods/${me.ids.email}/remove`, {}, { jar: me.jar, csrf: me.csrf });
    expect(last.status).toBe(409);
    expect(methodsOf(h, me.userId)).toEqual([{ kind: "email", subject: "dev@example.com" }]);
  });

  it("needs a fresh sign-in: an old session can't strip methods", async () => {
    const me = await linkedAccount();
    h.clock.now += 11 * 60 * 1000;
    const res = await h.postJson(`/api/v1/account/login-methods/${me.ids.github}/remove`, {}, { jar: me.jar, csrf: me.csrf });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "fresh" });
    expect(methodsOf(h, me.userId)).toHaveLength(2);
  });

  it("can't remove another account's method", async () => {
    const me = await linkedAccount();
    const other = await h.login("other@example.com");
    const res = await h.postJson(`/api/v1/account/login-methods/${me.ids.github}/remove`, {}, { jar: other.jar, csrf: other.csrf });
    expect(res.status).toBe(404);
    expect(methodsOf(h, me.userId)).toHaveLength(2);
  });

  it("the account page lists methods and offers to connect configured providers", async () => {
    const me = await linkedAccount();
    const html = await (await h.request("/account", { jar: me.jar })).text();
    expect(html).toContain('id="sign-in-methods"');
    expect(html).toContain('data-method="github"');
    expect(html).toContain('data-method="email"');
    expect(html).toContain('action="/auth/google/link"');
    expect(html).not.toContain('action="/auth/github/link"');
    expect(html).toContain("/remove");
    const me2 = (await (await h.request("/api/v1/me", { jar: me.jar })).json()) as { user: { login_methods: Array<{ kind: string }> } };
    expect(me2.user.login_methods.map((m) => m.kind).sort()).toEqual(["email", "github"]);
  });
});

describe("an identity the sign-in service disabled (account events)", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  /** A person with email and GitHub sign-in, and a sign-in-service identity that was disabled. */
  async function suspended() {
    const me = await h.login("octo@example.com");
    mockGithub(h);
    const state = await startLink(h, me.jar, me.csrf);
    await h.request(`/auth/github/callback?code=c&state=${state}`, { jar: me.jar });
    h.db.raw
      .prepare(
        `INSERT INTO login_methods (id, user_id, kind, issuer, subject, verified_at, created_at, disabled_at)
         VALUES ('lm_oidc', ?, 'oidc', 'https://id.issuer.test', 'user-1', 1, 1, ?)`,
      )
      .run(me.userId, h.clock.now);
    return me;
  }

  it("refuses sign-in with every other method of the same person", async () => {
    const me = await suspended();
    const { res, jar } = await githubSignIn(h);
    expect(res.status).toBe(403);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    await h.postJson("/auth/magic-link/start", { email: "octo@example.com" });
    const link = new URL(h.email.sent.at(-1)!.link);
    const mail = new CookieJar();
    expect((await h.request(link.pathname + link.search, { jar: mail })).status).toBe(403);
    expect(mail.get(SESSION_COOKIE)).toBeUndefined();
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?", me.userId)!.n).toBe(1);
  });

  it("ends a session made before or during the suspension", async () => {
    const me = await suspended();
    expect((await h.request("/api/v1/me", { jar: me.jar })).status).toBe(401);
    h.db.raw.prepare("UPDATE login_methods SET disabled_at = NULL WHERE id = 'lm_oidc'").run();
    expect((await h.request("/api/v1/me", { jar: me.jar })).status).toBe(200);
  });

  it("can't remove the disabled identity to lift the suspension", async () => {
    const me = await suspended();
    expect(await removeMethod(h.env.DB, me.userId, "lm_oidc")).toBe("disabled");
    expect(h.db.get("SELECT 1 AS x FROM login_methods WHERE id = 'lm_oidc'")).toEqual({ x: 1 });
    // Other methods can still be removed by the account (once it is allowed back in).
    const github = h.db.get<{ id: string }>("SELECT id FROM login_methods WHERE kind = 'github'")!.id;
    expect(await removeMethod(h.env.DB, me.userId, github)).toBe("removed");
  });
});

describe("one sign-in of each kind per account, enforced by the database", () => {
  it("a second GitHub identity for the same account is refused even when the check is raced", async () => {
    const h = await createHarness();
    const me = await h.login();
    const gh = (subject: string) => ({ kind: "github" as const, issuer: "github.com", subject, email: null, displayName: null, avatarUrl: null });
    expect(await linkMethod(h.env.DB, me.userId, gh("1"), h.clock.now)).toBe("linked");
    // Skip the app's own check, as a concurrent request would: the index still refuses.
    expect(() =>
      h.db.raw
        .prepare("INSERT INTO login_methods (id, user_id, kind, issuer, subject, verified_at, created_at) VALUES ('x', ?, 'github', 'github.com', '2', 1, 1)")
        .run(me.userId),
    ).toThrow(/UNIQUE/);
    expect(await linkMethod(h.env.DB, me.userId, gh("2"), h.clock.now)).toBe("kind_limit");
  });
});
