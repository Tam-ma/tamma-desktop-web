import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { b64urlEncode, b64urlJson, sha256 } from "../src/lib/crypto";
import { normalizeIssuer, oidcConfig, resetOidcVerifiers } from "../src/lib/oidc";
import { OidcTokenError, OidcVerifier } from "../src/lib/oidc-jwt";
import { getKeyring, verifySeatJwt } from "../src/lib/seat";
import { SESSION_COOKIE } from "../src/lib/session";
import { CookieJar, createHarness, deviceKeyThumbprint, json, type Harness } from "./helpers/harness";
import { DEVICE_CODE_GRANT, MockIssuer, newSigner, signJwt as signToken, type Signer } from "./helpers/mock-issuer";

// A local issuer only: never a real one.
const ISSUER = "https://id.issuer.test";
const CLIENT_ID = "tamma-desktop-web";
const DESKTOP_ID = "tamma-desktop";
const CALLBACK = "https://desktop.test/auth/oidc/callback";

function accessClaims(nowMs: number, over: Record<string, unknown> = {}, props: Record<string, unknown> = {}) {
  const now = Math.floor(nowMs / 1000);
  return {
    mode: "access",
    type: "user",
    properties: { id: "user-123", email: "Noor@Example.com", roles: ["member"], tenantId: "default", ...props },
    jti: `jti-${Math.random()}`,
    aud: CLIENT_ID,
    iss: ISSUER,
    sub: `user:${Math.random().toString(16).slice(2, 18)}`,
    iat: now,
    exp: now + 900,
    auth_time: now - 3600,
    ...over,
  };
}

async function setup(env: Record<string, string> = {}) {
  resetOidcVerifiers();
  const h = await createHarness({
    OIDC_ISSUER: ISSUER,
    OIDC_CLIENT_ID: CLIENT_ID,
    OIDC_DISPLAY_NAME: "Hamza Labs",
    OIDC_DESKTOP_CLIENT_ID: DESKTOP_ID,
    ...env,
  });
  const issuer = await MockIssuer.create(ISSUER, h.clock, h.mock);
  issuer
    .addClient({ id: CLIENT_ID, redirectUris: [CALLBACK], grants: ["authorization_code", "refresh_token"], ...(env.OIDC_CLIENT_SECRET ? { secret: "web-secret" } : {}) })
    .addClient({ id: DESKTOP_ID, redirectUris: [], grants: ["device_code", "refresh_token"] });
  return { h, issuer };
}

/** Browser: start at this site, sign in at the issuer, come back to the callback. */
async function webSignIn(h: Harness, issuer: MockIssuer, jar = new CookieJar(), query = "") {
  const start = await h.request(`/auth/oidc/start${query}`, { jar });
  expect(start.status).toBe(302);
  const authorize = new URL(start.headers.get("location")!);
  const back = issuer.authorize(authorize);
  const cb = new URL(back.headers.get("location") ?? "https://desktop.test/auth/oidc/callback");
  const res = await h.request(cb.pathname + cb.search, { jar });
  return { start: authorize, res, jar };
}

describe("OIDC sign-in on the web (PKCE, discovery)", () => {
  let h: Harness;
  let issuer: MockIssuer;
  beforeEach(async () => {
    ({ h, issuer } = await setup());
  });
  afterEach(() => vi.restoreAllMocks());

  it("public client: PKCE S256 and no secret; a new account keyed by (issuer, properties.id)", async () => {
    const { start, res, jar } = await webSignIn(h, issuer);
    expect(start.origin + start.pathname).toBe(`${ISSUER}/authorize`);
    expect(start.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(start.searchParams.get("code_challenge_method")).toBe("S256");
    expect(start.searchParams.get("redirect_uri")).toBe(CALLBACK);
    expect(start.searchParams.has("theme")).toBe(false);
    expect(res.status).toBe(302);
    expect(jar.get(SESSION_COOKIE)).toBeTruthy();
    const req = issuer.tokenRequests[0]!;
    expect(req.authorization).toBeNull();
    expect(req.body.has("client_secret")).toBe(false);
    expect(b64urlEncode(await sha256(req.body.get("code_verifier")!))).toBe(start.searchParams.get("code_challenge"));
    const m = h.db.get<{ user_id: string; issuer: string; subject: string; email: string }>("SELECT * FROM login_methods WHERE kind = 'oidc'")!;
    expect(m).toMatchObject({ issuer: ISSUER, subject: "user-123", email: "noor@example.com" });
  });

  it("confidential client: sends its secret by HTTP Basic (from env, never the repo) and passes the theme", async () => {
    ({ h, issuer } = await setup({ OIDC_CLIENT_SECRET: "web-secret", OIDC_THEME: "tamma-dark" }));
    const { start, res } = await webSignIn(h, issuer);
    expect(start.searchParams.get("theme")).toBe("tamma-dark");
    expect(res.status).toBe(302);
    const req = issuer.tokenRequests[0]!;
    expect(req.authorization).toBe(`Basic ${btoa(`${CLIENT_ID}:web-secret`)}`);
    expect(req.body.has("client_secret")).toBe(false);
    expect(req.body.get("code_verifier")).toBeTruthy();
  });

  it("a wrong client secret is refused by the issuer and signs no one in", async () => {
    ({ h, issuer } = await setup({ OIDC_CLIENT_SECRET: "wrong" }));
    const { res, jar } = await webSignIn(h, issuer);
    expect(res.status).toBe(400);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
  });

  it("fails closed when discovery is down, names another issuer, or points off the issuer's host", async () => {
    issuer.discoveryDown = true;
    expect((await h.request("/auth/oidc/start")).status).toBe(503);
    for (const bad of [{ issuer: "https://evil.test" }, { token_endpoint: "https://evil.test/token" }, { jwks_uri: "http://id.issuer.test/jwks" }]) {
      resetOidcVerifiers();
      issuer.discoveryDown = false;
      issuer.discoveryOverrides = bad;
      expect((await h.request("/auth/oidc/start")).status).toBe(503);
    }
  });

  it("refuses a discovery redirect even when its body is a valid discovery document", async () => {
    const url = `${ISSUER}/.well-known/openid-configuration`;
    const doc = {
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      jwks_uri: `${ISSUER}/.well-known/jwks.json`,
    };
    h.mock.on(url, () => Response.json(doc, { status: 302, headers: { Location: "https://other.test/discovery" } }));

    const res = await h.request("/auth/oidc/start");
    expect(res.status).toBe(503);
    expect(res.headers.get("location")).toBeNull();
    expect(h.mock.calls).toMatchObject([{ url, init: { redirect: "manual" } }]);
  });

  it("refuses a token endpoint redirect without signing in", async () => {
    const url = `${ISSUER}/token`;
    const token = await issuer.accessToken(CLIENT_ID, issuer.nextUser, Math.floor(h.clock.now / 1000));
    h.mock.on(url, () => Response.json({ access_token: token }, { status: 302, headers: { Location: "https://other.test/token" } }));

    const { res, jar } = await webSignIn(h, issuer);
    expect(res.status).toBe(400);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
    expect(h.mock.calls).toMatchObject([
      { url: `${ISSUER}/.well-known/openid-configuration`, init: { redirect: "manual" } },
      { url, init: { method: "POST", redirect: "manual" } },
    ]);
  });

  it("finds the same account when sub, email and roles change", async () => {
    await webSignIn(h, issuer);
    const userId = h.db.get<{ user_id: string }>("SELECT user_id FROM login_methods WHERE kind = 'oidc'")!.user_id;
    issuer.nextUser = { id: "user-123", email: "noor.new@example.com", roles: ["admin"] };
    const { res } = await webSignIn(h, issuer);
    expect(res.status).toBe(302);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM sessions ORDER BY created_at DESC LIMIT 1")!.user_id).toBe(userId);
  });

  it("keys the link on (issuer, properties.id): the same id at another issuer is a different identity", async () => {
    await webSignIn(h, issuer);
    const OTHER = "https://id.other-issuer.test";
    const h2Env = { ...h.env, OIDC_ISSUER: OTHER };
    const other = await MockIssuer.create(OTHER, h.clock, h.mock);
    other.addClient({ id: CLIENT_ID, redirectUris: [CALLBACK], grants: ["authorization_code"] });
    other.nextUser = { id: "user-123", email: "noor2@example.com" };
    const jar = new CookieJar();
    const start = await h.app.request("https://desktop.test/auth/oidc/start", {}, h2Env);
    jar.absorb(start);
    const back = new URL(other.authorize(new URL(start.headers.get("location")!)).headers.get("location")!);
    const res = await h.app.request(`https://desktop.test${back.pathname}${back.search}`, { headers: { cookie: jar.header() } }, h2Env);
    expect(res.status).toBe(302);
    const rows = h.db.raw.prepare("SELECT issuer, subject, user_id FROM login_methods WHERE kind = 'oidc' ORDER BY issuer").all() as Array<{ issuer: string; subject: string; user_id: string }>;
    expect(rows.map((r) => [r.issuer, r.subject])).toEqual([
      [ISSUER, "user-123"],
      [OTHER, "user-123"],
    ]);
    expect(rows[0]!.user_id).not.toBe(rows[1]!.user_id);
  });

  it("never matches an existing account by email", async () => {
    const existing = await h.login("noor@example.com");
    const { res, jar } = await webSignIn(h, issuer);
    expect(res.status).toBe(403);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'oidc'")).toBeUndefined();
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = ?", existing.userId)!.n).toBe(1);
  });

  it("links to a signed-in account explicitly, then signs in to it", async () => {
    const me = await h.login("dev@example.com");
    const link = await h.postForm("/auth/oidc/link", { csrf_token: me.csrf }, { jar: me.jar });
    const back = new URL(issuer.authorize(new URL(link.headers.get("location")!)).headers.get("location")!);
    const cb = await h.request(back.pathname + back.search, { jar: me.jar });
    expect(cb.headers.get("location")).toBe("/account?methods=linked#sign-in-methods");
    const { res } = await webSignIn(h, issuer);
    expect(res.status).toBe(302);
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM sessions ORDER BY created_at DESC LIMIT 1")!.user_id).toBe(me.userId);
  });

  it("never stores or logs the service's tokens or the person's email", async () => {
    const logs: string[] = [];
    for (const k of ["log", "warn", "error", "info"] as const) vi.spyOn(console, k).mockImplementation((...a: unknown[]) => void logs.push(a.join(" ")));
    await webSignIn(h, issuer);
    issuer.claimOverrides = { aud: "someone-else" };
    await webSignIn(h, issuer);
    const dump = JSON.stringify(
      h.db.raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().flatMap((t) => h.db.raw.prepare(`SELECT * FROM "${(t as { name: string }).name}"`).all()),
    );
    expect(dump).not.toMatch(/user:[0-9a-f]{16}:/); // no refresh token
    expect(dump).not.toContain("eyJ"); // no JWT
    expect(logs.join("\n")).not.toContain("noor");
    expect(logs.join("\n")).not.toContain("eyJ");
    expect(logs.join("\n")).toContain("oauth oidc exchange failed: aud");
  });

  it("a fresh sign-in asks the service again and trusts a recent auth_time only", async () => {
    const me = await h.login("dev@example.com");
    const link = await h.postForm("/auth/oidc/link", { csrf_token: me.csrf }, { jar: me.jar });
    const back = new URL(issuer.authorize(new URL(link.headers.get("location")!)).headers.get("location")!);
    await h.request(back.pathname + back.search, { jar: me.jar });
    const page = await (await h.request("/login?reauth=1&next=%2Faccount", { jar: me.jar })).text();
    expect(page).toContain("/auth/oidc/start?redirect_to=%2Faccount&amp;reauth=1");
    const { start } = await webSignIn(h, issuer, me.jar, "?reauth=1");
    expect(start.searchParams.get("prompt")).toBe("login");
    expect(start.searchParams.get("max_age")).toBe("0");
    expect(h.db.get<{ fresh_auth_at: number | null }>("SELECT fresh_auth_at FROM sessions ORDER BY created_at DESC LIMIT 1")!.fresh_auth_at).toBe(
      Math.floor(h.clock.now / 1000) * 1000,
    );
    // Silent single sign-on: an old auth_time is not fresh.
    h.clock.now += 1000;
    await webSignIn(h, issuer, new CookieJar());
    expect(h.db.get<{ fresh_auth_at: number | null }>("SELECT fresh_auth_at FROM sessions ORDER BY created_at DESC LIMIT 1")!.fresh_auth_at).toBeNull();
  });

  it("is off until an issuer is configured: today's sign-in only", async () => {
    const bare = await createHarness();
    expect((await bare.request("/auth/oidc/start")).status).toBe(503);
    const login = await (await bare.request("/login")).text();
    expect(login).not.toContain("/auth/oidc/start");
    expect(login).toContain("/auth/github/start");
    expect(await (await bare.request("/api/v1/sign-in/config")).json()).toEqual({ oidc: null });
    expect((await bare.postJson("/api/v1/device/oidc/exchange", {})).status).toBe(404);
    expect((await bare.request("/login")).headers.get("content-security-policy")).not.toContain(ISSUER);
    expect(await (await h.request("/login")).text()).toContain("Continue with Hamza Labs");
    expect((await h.request("/login")).headers.get("content-security-policy")).toContain(`form-action 'self'`);
    expect((await h.request("/login")).headers.get("content-security-policy")).toContain(ISSUER);
  });

  for (const [name, mutate] of [
    ["wrong audience (the Desktop client's token)", { aud: DESKTOP_ID }],
    ["audience array", { aud: [CLIENT_ID] }],
    ["wrong issuer", { iss: "https://evil.test" }],
    ["expired beyond leeway", { exp: Math.floor(Date.UTC(2026, 10, 29, 12, 0, 0) / 1000) - 61 }],
    ["refresh-mode token", { mode: "refresh" }],
    ["other subject type", { type: "service" }],
    ["no properties.id", { properties: { email: "x@example.com" } }],
  ] as const) {
    it(`refuses a token with ${name}`, async () => {
      issuer.claimOverrides = mutate;
      const { res, jar } = await webSignIn(h, issuer);
      expect(res.status).toBe(400);
      expect(jar.get(SESSION_COOKIE)).toBeUndefined();
      expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
    });
  }

  it("accepts a token expired within the 60 s leeway", async () => {
    issuer.claimOverrides = { exp: Math.floor(h.clock.now / 1000) - 30 };
    expect((await webSignIn(h, issuer)).res.status).toBe(302);
  });
});

describe("Tamma Desktop with the sign-in service (device code at the issuer, exchange here)", () => {
  let h: Harness;
  let issuer: MockIssuer;
  let jkt: string;
  beforeEach(async () => {
    ({ h, issuer } = await setup());
    jkt = await deviceKeyThumbprint();
  });

  /** What Tamma Desktop does: RFC 8628 at the issuer as the public Desktop client. */
  async function desktopDeviceSignIn(approve = true) {
    const form = (b: Record<string, string>) => ({ method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(b).toString() });
    const start = (await (await h.mock.fetch(`${ISSUER}/device_authorization`, form({ client_id: DESKTOP_ID }))).json()) as Record<string, string>;
    expect(start.verification_uri).toBe(`${ISSUER}/activate`);
    const poll = async () => (await h.mock.fetch(`${ISSUER}/token`, form({ grant_type: DEVICE_CODE_GRANT, device_code: start.device_code!, client_id: DESKTOP_ID }))).json() as Promise<Record<string, unknown>>;
    expect((await poll()).error).toBe("authorization_pending");
    expect((await poll()).error).toBe("slow_down");
    if (approve) issuer.approve(start.user_code!);
    else issuer.deny(start.user_code!);
    h.clock.now += 10_000;
    return poll();
  }

  const exchange = (access_token: string, extra: Record<string, unknown> = {}) =>
    h.postJson("/api/v1/device/oidc/exchange", { access_token, device_id: "desk-1", key_thumbprint: jkt, label: "Studio", ...extra });

  const refresh = async (refresh_token: string) => {
    const res = await h.mock.fetch(`${ISSUER}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token, client_id: DESKTOP_ID }).toString(),
    });
    return { status: res.status, body: (await res.json()) as Record<string, string> };
  };

  it("publishes the Desktop client config for the app", async () => {
    expect(await (await h.request("/api/v1/sign-in/config")).json()).toEqual({
      oidc: { issuer: ISSUER, client_id: DESKTOP_ID, display_name: "Hamza Labs", loopback: false },
    });
    const withLoopback = await createHarness({ OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: CLIENT_ID, OIDC_DESKTOP_CLIENT_ID: DESKTOP_ID, OIDC_DESKTOP_LOOPBACK: "on" });
    expect(((await (await withLoopback.request("/api/v1/sign-in/config")).json()) as { oidc: { loopback: boolean } }).oidc.loopback).toBe(true);
    const webOnly = await createHarness({ OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: CLIENT_ID });
    expect(await (await webOnly.request("/api/v1/sign-in/config")).json()).toEqual({ oidc: null });
  });

  it("device code → exchange → a Tamma seat for a brand-new account with no GitHub", async () => {
    const tokens = await desktopDeviceSignIn();
    expect(typeof tokens.access_token).toBe("string");
    expect(typeof tokens.refresh_token).toBe("string");
    const res = await exchange(tokens.access_token as string);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; seat_jwt: string; refresh_token: string; brain_url: string };
    expect(body.status).toBe("approved");
    expect(body.brain_url).toBe("https://brain.test");
    const ids = h.db.get<{ user_id: string; account_id: string }>(
      "SELECT m.user_id, a.id AS account_id FROM login_methods m JOIN accounts a ON a.owner_user_id = m.user_id WHERE m.kind = 'oidc' AND m.issuer = ? AND m.subject = 'user-123'",
      ISSUER,
    )!;
    const ring = await getKeyring(h.env.SEAT_SIGNING_KEYS_JSON);
    // Brain keeps its own seat JWTs: Tamma's ids, never the service's.
    const claims = await verifySeatJwt(body.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now });
    expect(claims).toMatchObject({ sub: ids.user_id, tid: ids.account_id, cnf: { jkt } });
    expect(h.db.get<{ label: string }>("SELECT label FROM desktop_devices WHERE device_id = 'desk-1'")!.label).toBe("Studio");
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'github'")).toBeUndefined();
  });

  it("a denied device code gives no tokens", async () => {
    expect((await desktopDeviceSignIn(false)).error).toBe("access_denied");
  });

  it("uses each access token once, and only one minted for the Desktop client", async () => {
    const tokens = await desktopDeviceSignIn();
    expect((await exchange(tokens.access_token as string)).status).toBe(200);
    const again = await exchange(tokens.access_token as string);
    expect(again.status).toBe(401);
    expect(await again.json()).toEqual({ error: "token_used" });
    // A token for the web client (aud = web) can't enroll a device.
    const webToken = await issuer.accessToken(CLIENT_ID, issuer.nextUser, Math.floor(h.clock.now / 1000));
    expect((await exchange(webToken)).status).toBe(401);
    expect((await exchange("not-a-jwt")).status).toBe(401);
    expect((await h.postJson("/api/v1/device/oidc/exchange", { access_token: webToken, device_id: "bad id!", key_thumbprint: jkt })).status).toBe(400);
  });

  it("refresh rotates; a new access token re-enrolls the same account; reuse revokes the family", async () => {
    const tokens = await desktopDeviceSignIn();
    await exchange(tokens.access_token as string);
    const first = await refresh(tokens.refresh_token as string);
    expect(first.status).toBe(200);
    expect(first.body.refresh_token).not.toBe(tokens.refresh_token);
    // Racing within 120 s: the same next tokens.
    expect((await refresh(tokens.refresh_token as string)).body.refresh_token).toBe(first.body.refresh_token);
    const again = await exchange(first.body.access_token!);
    expect(again.status).toBe(200);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM desktop_devices")!.n).toBe(1);
    // Reuse after the grace window: invalid_grant, and the rotated token dies too.
    h.clock.now += 121_000;
    const reused = await refresh(tokens.refresh_token as string);
    expect(reused).toEqual({ status: 400, body: expect.objectContaining({ error: "invalid_grant" }) });
    expect((await refresh(first.body.refresh_token!)).body.error).toBe("invalid_grant");
  });

  it("never matches an existing account by email and enrolls nothing", async () => {
    await h.login("noor@example.com");
    const tokens = await desktopDeviceSignIn();
    const res = await exchange(tokens.access_token as string);
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: "email_in_use" });
    expect(h.db.get("SELECT 1 FROM desktop_devices")).toBeUndefined();
  });

  it("refuses with 503 (and enrolls nothing) when the issuer's keys can't be read", async () => {
    const tokens = await desktopDeviceSignIn();
    resetOidcVerifiers();
    issuer.jwksDown = true;
    const res = await exchange(tokens.access_token as string);
    expect(res.status).toBe(503);
    expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
  });
});

describe("OidcVerifier (ES256 + JWKS)", () => {
  const now = Date.UTC(2026, 10, 29, 12, 0, 0);
  let signer: Signer;
  let keys: Array<Record<string, unknown>>;
  let calls: number;
  let down: boolean;
  const fetchJwks = (async () => {
    calls++;
    return down ? new Response("x", { status: 500 }) : json({ keys });
  }) as unknown as typeof fetch;

  beforeEach(async () => {
    signer = await newSigner("k1");
    keys = [signer.jwk];
    calls = 0;
    down = false;
  });

  const code = async (p: Promise<unknown>) => {
    try {
      await p;
      return "ok";
    } catch (e) {
      return e instanceof OidcTokenError ? e.code : "other";
    }
  };

  it("verifies a good token, caches the JWKS and returns properties.id", async () => {
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    const t = await signToken(signer, accessClaims(now));
    expect((await v.verify(t, fetchJwks, now)).id).toBe("user-123");
    await v.verify(t, fetchJwks, now + 1000);
    expect(calls).toBe(1);
  });

  it("refuses alg none / HS256, a bad signature and a wrong key", async () => {
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    const good = await signToken(signer, accessClaims(now));
    const [h, p] = good.split(".");
    expect(await code(v.verify(`${b64urlJson({ alg: "none", kid: "k1" })}.${p}.`, fetchJwks, now))).toBe("alg");
    expect(await code(v.verify(`${b64urlJson({ alg: "HS256", kid: "k1" })}.${p}.${good.split(".")[2]}`, fetchJwks, now))).toBe("alg");
    const tampered = `${h}.${b64urlJson({ ...accessClaims(now), properties: { id: "admin" } })}.${good.split(".")[2]}`;
    expect(await code(v.verify(tampered, fetchJwks, now))).toBe("signature");
    const other = await newSigner("k1");
    expect(await code(v.verify(await signToken(other, accessClaims(now)), fetchJwks, now))).toBe("signature");
    expect(await code(v.verify("a.b", fetchJwks, now))).toBe("malformed");
    expect(await code(v.verify(42, fetchJwks, now))).toBe("malformed");
  });

  it("re-reads the JWKS for an unknown kid, at most once per 30 s", async () => {
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    await v.verify(await signToken(signer, accessClaims(now)), fetchJwks, now);
    expect(calls).toBe(1);
    const rotated = await newSigner("k2");
    keys = [signer.jwk, rotated.jwk];
    const t2 = await signToken(rotated, accessClaims(now));
    expect(await code(v.verify(t2, fetchJwks, now + 10_000))).toBe("jwks_cooldown");
    expect(calls).toBe(1);
    expect(await code(v.verify(t2, fetchJwks, now + 31_000))).toBe("ok");
    expect(calls).toBe(2);
    const stray = await newSigner("k-unknown");
    const t3 = await signToken(stray, accessClaims(now));
    expect(await code(v.verify(t3, fetchJwks, now + 32_000))).toBe("jwks_cooldown");
    expect(await code(v.verify(t3, fetchJwks, now + 33_000))).toBe("jwks_cooldown");
    expect(calls).toBe(2);
    // After the interval it is read again; still unknown, so it is refused for good.
    expect(await code(v.verify(t3, fetchJwks, now + 62_000))).toBe("unknown_kid");
    expect(calls).toBe(3);
  });

  it("fails closed when the JWKS can't be fetched", async () => {
    down = true;
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    expect(await code(v.verify(await signToken(signer, accessClaims(now)), fetchJwks, now))).toBe("jwks_unavailable");
    const throwing = (async () => {
      throw new Error("network");
    }) as unknown as typeof fetch;
    expect(await code(new OidcVerifier(ISSUER, CLIENT_ID).verify(await signToken(signer, accessClaims(now)), throwing, now))).toBe("jwks_unavailable");
  });

  it("ignores non-P-256 and non-signing keys in the JWKS", async () => {
    keys = [{ ...signer.jwk, crv: "P-384" }, { ...signer.jwk, use: "enc" }];
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    expect(await code(v.verify(await signToken(signer, accessClaims(now)), fetchJwks, now))).toBe("unknown_kid");
  });
});

describe("OIDC config", () => {
  it("accepts only an https issuer and trims the trailing slash; secrets and flags come from env", () => {
    expect(normalizeIssuer("https://auth.example.com/")).toBe("https://auth.example.com");
    expect(normalizeIssuer("https://auth.example.com/tenant/tamma")).toBe("https://auth.example.com/tenant/tamma");
    for (const bad of ["http://auth.example.com", "https://u:p@auth.example.com", "https://auth.example.com/?x=1", "https://auth.example.com/#f", "not a url", "", undefined]) {
      expect(normalizeIssuer(bad)).toBeNull();
    }
    expect(oidcConfig({ DB: null as never, OIDC_ISSUER: "https://a.example", OIDC_CLIENT_ID: "" })).toBeNull();
    const cfg = oidcConfig({ DB: null as never, OIDC_ISSUER: "https://a.example", OIDC_CLIENT_ID: "c" })!;
    expect(cfg).toMatchObject({ displayName: "your Tamma ID", clientSecret: null, theme: null, desktopClientId: null, desktopLoopback: false });
  });
});
