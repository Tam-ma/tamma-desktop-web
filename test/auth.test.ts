import { beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/index";
import { b64urlEncode, sha256 } from "../src/lib/crypto";
import { senderFromEnv } from "../src/lib/email";
import { OAUTH_STATE_COOKIE } from "../src/routes/auth";
import { SESSION_COOKIE } from "../src/lib/session";
import { safeRedirect } from "../src/lib/validate";
import { CookieJar, createHarness, json, type Harness } from "./helpers/harness";

async function startOAuth(h: Harness, provider: "github" | "google", redirectTo = "/account") {
  const jar = new CookieJar();
  const res = await h.request(`/auth/${provider}/start?redirect_to=${encodeURIComponent(redirectTo)}`, { jar });
  expect(res.status).toBe(302);
  const loc = new URL(res.headers.get("location")!);
  return { jar, loc, state: loc.searchParams.get("state")! };
}

function mockGithub(h: Harness, opts: { verified?: boolean; capture?: (body: URLSearchParams) => void } = {}) {
  h.mock
    .on("https://github.com/login/oauth/access_token", (_u, init) => {
      opts.capture?.(new URLSearchParams(String(init?.body)));
      return json({ access_token: "gho_test", token_type: "bearer" });
    })
    .on("https://api.github.com/user/emails", () =>
      json([
        { email: "Other@Example.com", primary: false, verified: false },
        { email: "Octo@Example.com", primary: true, verified: opts.verified ?? true },
      ]),
    )
    .on("https://api.github.com/user", (u) =>
      u.pathname === "/user" ? json({ id: 4242, login: "octo", name: "Octo Cat", avatar_url: "https://avatars.example/o.png" }) : json({}, 404),
    );
}

describe("GitHub OAuth (PKCE)", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  it("start sets a state cookie, stores only the state hash, and sends a S256 challenge", async () => {
    const { jar, loc, state } = await startOAuth(h, "github");
    expect(loc.origin + loc.pathname).toBe("https://github.com/login/oauth/authorize");
    expect(loc.searchParams.get("client_id")).toBe("gh-client");
    expect(loc.searchParams.get("redirect_uri")).toBe("https://desktop.test/auth/github/callback");
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expect(jar.get(OAUTH_STATE_COOKIE)).toBe(state);
    expect(h.db.get("SELECT 1 FROM oauth_states WHERE state_hash = ?", state)).toBeUndefined();
    const row = h.db.get<{ code_verifier: string }>("SELECT code_verifier FROM oauth_states")!;
    expect(b64urlEncode(await sha256(row.code_verifier))).toBe(loc.searchParams.get("code_challenge"));
  });

  it("callback exchanges the code with the PKCE verifier, upserts user+account+identity, issues a secure session", async () => {
    let tokenBody: URLSearchParams | undefined;
    mockGithub(h, { capture: (b) => (tokenBody = b) });
    const { jar, state } = await startOAuth(h, "github", "/pricing");
    const verifier = h.db.get<{ code_verifier: string }>("SELECT code_verifier FROM oauth_states")!.code_verifier;
    const res = await h.request(`/auth/github/callback?code=abc&state=${state}`, { jar });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/pricing");
    expect(tokenBody?.get("code_verifier")).toBe(verifier);
    const setCookie = res.headers.getSetCookie().find((c) => c.startsWith(`${SESSION_COOKIE}=`))!;
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/Secure/);
    expect(setCookie).toMatch(/SameSite=Lax/);
    const user = h.db.get<{ id: string; email: string; display_name: string }>("SELECT * FROM users")!;
    expect(user.email).toBe("octo@example.com");
    expect(user.display_name).toBe("Octo Cat");
    expect(
      h.db.get("SELECT 1 FROM login_methods WHERE kind = 'github' AND issuer = 'github.com' AND subject = '4242' AND user_id = ?", user.id),
    ).toBeTruthy();
    expect(h.db.get<{ seat_tier: string }>("SELECT seat_tier FROM accounts WHERE owner_user_id = ?", user.id)!.seat_tier).toBe("free");
    // Raw session token never stored.
    expect(h.db.get("SELECT 1 FROM sessions WHERE id_hash = ?", jar.get(SESSION_COOKIE)!)).toBeUndefined();
    const me = (await (await h.request("/api/v1/me", { jar })).json()) as {
      user: { email: string };
      account: { seat_tier: string; effective_seat_tier: string; tamma_ai_enabled: boolean };
    };
    expect(me.user.email).toBe("octo@example.com");
    expect(me.account).toMatchObject({ seat_tier: "free", effective_seat_tier: "free", tamma_ai_enabled: true });

    // With BETA_PROGRAM=on, /api/v1/me distinguishes stored billing tier ("free") from effective tier ("pro").
    const betaH = await createHarness({ BETA_PROGRAM: "on" });
    const betaLogin = await betaH.login("beta-me@example.com");
    const betaMe = (await (await betaH.request("/api/v1/me", { jar: betaLogin.jar })).json()) as {
      account: { seat_tier: string; effective_seat_tier: string; tamma_ai_enabled: boolean };
    };
    expect(betaMe.account).toMatchObject({ seat_tier: "free", effective_seat_tier: "pro", tamma_ai_enabled: true });
    // State is single use.
    const replay = await h.request(`/auth/github/callback?code=abc&state=${state}`, { headers: { cookie: `${OAUTH_STATE_COOKIE}=${state}` } });
    expect(replay.status).toBe(400);
  });

  it("rejects a state mismatch (login CSRF) without calling GitHub", async () => {
    mockGithub(h);
    const { jar } = await startOAuth(h, "github");
    const res = await h.request(`/auth/github/callback?code=abc&state=${"x".repeat(43)}`, { jar });
    expect(res.status).toBe(400);
    expect(h.mock.calls).toHaveLength(0);
    expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
  });

  it("rejects a callback without the browser state cookie", async () => {
    mockGithub(h);
    const { state } = await startOAuth(h, "github");
    expect((await h.request(`/auth/github/callback?code=abc&state=${state}`)).status).toBe(400);
  });

  it("rejects an unverified primary email", async () => {
    mockGithub(h, { verified: false });
    const { jar, state } = await startOAuth(h, "github");
    const res = await h.request(`/auth/github/callback?code=abc&state=${state}`, { jar });
    expect(res.status).toBe(400);
    expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
  });

  it("drops external redirect_to targets (open redirect)", async () => {
    mockGithub(h);
    const { jar, state } = await startOAuth(h, "github", "https://evil.example/phish");
    const res = await h.request(`/auth/github/callback?code=abc&state=${state}`, { jar });
    expect(res.headers.get("location")).toBe("/account");
  });
});

describe("Google OAuth / OIDC (PKCE)", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  const mockGoogle = (verified: boolean | string) =>
    h.mock
      .on("https://oauth2.googleapis.com/token", (_u, init) => {
        const b = new URLSearchParams(String(init?.body));
        return b.get("code_verifier") && b.get("grant_type") === "authorization_code" ? json({ access_token: "ya29" }) : json({}, 400);
      })
      .on("https://openidconnect.googleapis.com/v1/userinfo", () =>
        json({ sub: "1098", email: "Ada@Example.org", email_verified: verified, name: "Ada", picture: "https://lh3.example/a.png" }),
      );

  it("signs in with a verified Google account as a new account", async () => {
    mockGoogle(true);
    const { jar, loc, state } = await startOAuth(h, "google");
    expect(loc.origin + loc.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(loc.searchParams.get("scope")).toBe("openid email profile");
    const res = await h.request(`/auth/google/callback?code=c&state=${state}`, { jar });
    expect(res.status).toBe(302);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM accounts")!.n).toBe(1);
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'google' AND subject = '1098'")).toBeTruthy();
  });

  it("never joins a Google sign-in to an existing account by its verified email", async () => {
    const existing = await h.login("ada@example.org"); // pre-existing email-link user
    mockGoogle(true);
    const { jar, state } = await startOAuth(h, "google");
    const res = await h.request(`/auth/google/callback?code=c&state=${state}`, { jar });
    expect(res.status).toBe(403);
    expect(await res.text()).toContain("already belongs to a Tamma account");
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'google'")).toBeUndefined();
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = ?", existing.userId)!.n).toBe(1);
  });

  it("rejects state mismatch and unverified email", async () => {
    mockGoogle(false);
    const a = await startOAuth(h, "google");
    expect((await h.request(`/auth/google/callback?code=c&state=${"y".repeat(43)}`, { jar: a.jar })).status).toBe(400);
    const b = await startOAuth(h, "google");
    expect((await h.request(`/auth/google/callback?code=c&state=${b.state}`, { jar: b.jar })).status).toBe(400);
    expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
  });

  it("does not accept a GitHub state at the Google callback", async () => {
    mockGoogle(true);
    const gh = await startOAuth(h, "github");
    expect((await h.request(`/auth/google/callback?code=c&state=${gh.state}`, { jar: gh.jar })).status).toBe(400);
  });
});

describe("Email magic link", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  it("stores only a hash, is single use, and honours a safe redirect_to", async () => {
    const res = await h.postJson("/auth/magic-link/start", { email: "  Grace@Example.com ", redirect_to: "/device?code=BCDF-GHJK" });
    expect(await res.json()).toEqual({ ok: true });
    expect(h.email.sent).toHaveLength(1);
    const link = new URL(h.email.sent[0]!.link);
    expect(h.email.sent[0]!.to).toBe("grace@example.com");
    expect(link.origin + link.pathname).toBe("https://desktop.test/auth/magic-link/verify");
    const token = link.searchParams.get("token")!;
    expect(token).toHaveLength(43);
    expect(h.db.get("SELECT 1 FROM magic_links WHERE token_hash = ?", token)).toBeUndefined();

    const jar = new CookieJar();
    const ok = await h.request(link.pathname + link.search, { jar });
    expect(ok.status).toBe(302);
    expect(ok.headers.get("location")).toBe("/device?code=BCDF-GHJK");
    expect(jar.get(SESSION_COOKIE)).toBeTruthy();
    expect(h.db.get<{ email_verified_at: number }>("SELECT email_verified_at FROM users")!.email_verified_at).toBe(h.clock.now);

    const reuse = await h.request(link.pathname + link.search);
    expect(reuse.status).toBe(400);
  });

  it("rejects expired links", async () => {
    await h.postJson("/auth/magic-link/start", { email: "late@example.com" });
    const link = new URL(h.email.sent[0]!.link);
    h.clock.now += 15 * 60 * 1000 + 1;
    expect((await h.request(link.pathname + link.search)).status).toBe(400);
  });

  it("rejects open redirects in redirect_to", async () => {
    for (const evil of ["https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)", "/%0d%0aSet-Cookie:x"]) {
      h.email.sent.length = 0;
      await h.postJson("/auth/magic-link/start", { email: `r${h.clock.now++}@example.com`, redirect_to: evil });
      const link = new URL(h.email.sent[0]!.link);
      const res = await h.request(link.pathname + link.search);
      const loc = res.headers.get("location")!;
      expect(loc.startsWith("/")).toBe(true);
      expect(loc.startsWith("//")).toBe(false);
      expect(new URL(loc, "https://desktop.test").origin).toBe("https://desktop.test");
    }
  });

  it("validates email, rate-limits silently, and works as a no-JS form", async () => {
    expect((await h.postJson("/auth/magic-link/start", { email: "not-an-email" })).status).toBe(400);
    for (let i = 0; i < 7; i++) await h.postJson("/auth/magic-link/start", { email: "spam@example.com" });
    expect(h.email.sent).toHaveLength(5);
    const form = await h.postForm("/auth/magic-link/start", { email: "form@example.com", redirect_to: "/pricing" });
    expect(form.status).toBe(303);
    expect(form.headers.get("location")).toBe("/login?sent=1&next=%2Fpricing");
  });

  it("returns 503 in production when no email provider is configured; selects Resend when keyed", async () => {
    const prod = await createHarness({ ENVIRONMENT: "production" });
    const bare = createApp({ fetch: prod.mock.fetch, now: () => prod.clock.now }); // no injected sink
    const res = await bare.request(
      "https://desktop.test/auth/magic-link/start",
      { method: "POST", body: JSON.stringify({ email: "a@example.com" }), headers: { "content-type": "application/json" } },
      prod.env,
    );
    expect(res.status).toBe(503);
    expect(senderFromEnv({ ...prod.env, RESEND_API_KEY: "re_x" }, fetch)?.name).toBe("resend");
  });
});

describe("logout", () => {
  it("requires the CSRF token and deletes the session", async () => {
    const h = await createHarness();
    const { jar, csrf } = await h.login();
    expect((await h.postJson("/auth/logout", {}, { jar })).status).toBe(403);
    const ok = await h.postJson("/auth/logout", {}, { jar, csrf });
    expect(ok.status).toBe(200);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM sessions")!.n).toBe(0);
    expect((await h.request("/api/v1/me", { jar })).status).toBe(401);
  });
});

describe("safeRedirect", () => {
  it("only allows same-origin relative paths", () => {
    expect(safeRedirect("/account")).toBe("/account");
    expect(safeRedirect("/device?code=AB")).toBe("/device?code=AB");
    // Dot-segment normalisation must not produce a protocol-relative URL.
    for (const dot of ["/a/..//evil.com", "/./\u002fevil.com", "/.//evil.com", "/x/../..//evil.com/p?q=1"]) {
      const out = safeRedirect(dot);
      expect(out.startsWith("//")).toBe(false);
      expect(new URL(out, "https://desktop.test").origin).toBe("https://desktop.test");
    }
    for (const bad of ["", "account", "//evil", "/\\evil", "\\\\evil", "https://evil", "/a\nb", "/a\\b", undefined, 42, "/" + "a".repeat(600)]) {
      expect(safeRedirect(bad)).toBe("/account");
    }
  });
});
