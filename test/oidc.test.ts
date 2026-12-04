import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { b64urlEncode, b64urlJson, sha256, utf8 } from "../src/lib/crypto";
import { normalizeIssuer, oidcConfig, resetOidcVerifiers } from "../src/lib/oidc";
import { OidcTokenError, OidcVerifier } from "../src/lib/oidc-jwt";
import { SESSION_COOKIE } from "../src/lib/session";
import { CookieJar, createHarness, json, type Harness } from "./helpers/harness";

// A fake issuer: never the real service. Local keys, local JWKS, signed test tokens.
const ISSUER = "https://id.issuer.test";
const CLIENT_ID = "tamma-desktop-web";

interface TestSigner {
  kid: string;
  privateKey: webcrypto.CryptoKey;
  jwk: Record<string, unknown>;
}

async function newSigner(kid: string): Promise<TestSigner> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as unknown as webcrypto.CryptoKeyPair;
  const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { kid, privateKey: pair.privateKey, jwk: { kty: "EC", crv: "P-256", x: pub.x, y: pub.y, kid, alg: "ES256", use: "sig" } };
}

async function signToken(signer: TestSigner, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  const h = b64urlJson({ alg: "ES256", typ: "JWT", kid: signer.kid, ...header });
  const p = b64urlJson(claims);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.privateKey, utf8(`${h}.${p}`)));
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

function accessClaims(nowMs: number, over: Record<string, unknown> = {}, props: Record<string, unknown> = {}) {
  const now = Math.floor(nowMs / 1000);
  return {
    mode: "access",
    type: "user",
    properties: { id: "user-123", email: "Noor@Example.com", roles: ["member"], tenantId: "default", ...props },
    jti: "jti-1",
    aud: CLIENT_ID,
    iss: ISSUER,
    // `sub` is a hash of properties at the service: it changes, so it must not matter.
    sub: `user:${Math.random().toString(16).slice(2, 18)}`,
    iat: now,
    exp: now + 900,
    auth_time: now - 3600,
    ...over,
  };
}

interface FakeIssuer {
  signer: TestSigner;
  jwks: Array<Record<string, unknown>>;
  jwksCalls: number;
  jwksDown: boolean;
  nextAccessToken: () => Promise<string>;
  tokenBodies: URLSearchParams[];
}

function installIssuer(h: Harness, signer: TestSigner): FakeIssuer {
  const fake: FakeIssuer = {
    signer,
    jwks: [signer.jwk],
    jwksCalls: 0,
    jwksDown: false,
    nextAccessToken: () => signToken(signer, accessClaims(h.clock.now)),
    tokenBodies: [],
  };
  h.mock
    .on(`${ISSUER}/.well-known/jwks.json`, () => {
      fake.jwksCalls++;
      return fake.jwksDown ? new Response("down", { status: 503 }) : json({ keys: fake.jwks });
    })
    .on(`${ISSUER}/token`, async (_u, init) => {
      const body = new URLSearchParams(String(init?.body));
      fake.tokenBodies.push(body);
      if (body.get("grant_type") !== "authorization_code" || !body.get("code_verifier") || body.get("client_id") !== CLIENT_ID) {
        return json({ error: "invalid_grant" }, 400);
      }
      return json({ access_token: await fake.nextAccessToken(), token_type: "bearer", expires_in: 900, refresh_token: "user:abc:REFRESH-SECRET-1" });
    });
  return fake;
}

async function oidcSignIn(h: Harness, jar = new CookieJar(), query = "") {
  const start = await h.request(`/auth/oidc/start${query}`, { jar });
  expect(start.status).toBe(302);
  const loc = new URL(start.headers.get("location")!);
  const res = await h.request(`/auth/oidc/callback?code=code-1&state=${loc.searchParams.get("state")}`, { jar });
  return { start: loc, res, jar };
}

describe("OIDC sign-in service (public client, PKCE)", () => {
  let h: Harness;
  let fake: FakeIssuer;
  beforeEach(async () => {
    resetOidcVerifiers();
    h = await createHarness({ OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: CLIENT_ID, OIDC_DISPLAY_NAME: "Al Ummah Now" });
    fake = installIssuer(h, await newSigner("k1"));
  });
  afterEach(() => vi.restoreAllMocks());

  it("sends PKCE S256 and no client secret, then creates a new account keyed by properties.id", async () => {
    const { start, res, jar } = await oidcSignIn(h);
    expect(start.origin + start.pathname).toBe(`${ISSUER}/authorize`);
    expect(start.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(start.searchParams.get("response_type")).toBe("code");
    expect(start.searchParams.get("code_challenge_method")).toBe("S256");
    expect(start.searchParams.get("redirect_uri")).toBe("https://desktop.test/auth/oidc/callback");
    expect(start.searchParams.has("client_secret")).toBe(false);

    expect(res.status).toBe(302);
    expect(jar.get(SESSION_COOKIE)).toBeTruthy();
    const body = fake.tokenBodies[0]!;
    expect(body.has("client_secret")).toBe(false);
    expect(b64urlEncode(await sha256(body.get("code_verifier")!))).toBe(start.searchParams.get("code_challenge"));

    const m = h.db.get<{ user_id: string; issuer: string; subject: string; email: string }>("SELECT * FROM login_methods WHERE kind = 'oidc'")!;
    expect(m).toMatchObject({ issuer: ISSUER, subject: "user-123", email: "noor@example.com" });
    expect(h.db.get<{ email: string }>("SELECT email FROM users WHERE id = ?", m.user_id)!.email).toBe("noor@example.com");
  });

  it("finds the same account when sub, email and roles change (properties.id is the key)", async () => {
    await oidcSignIn(h);
    const userId = h.db.get<{ user_id: string }>("SELECT user_id FROM login_methods WHERE kind = 'oidc'")!.user_id;
    fake.nextAccessToken = () => signToken(fake.signer, accessClaims(h.clock.now, { sub: "user:different" }, { email: "noor.new@example.com", roles: ["admin"] }));
    const { res } = await oidcSignIn(h);
    expect(res.status).toBe(302);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(1);
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM sessions ORDER BY created_at DESC LIMIT 1")!.user_id).toBe(userId);
  });

  it("keys the link on (issuer, properties.id): the same id at another issuer is a different identity", async () => {
    await oidcSignIn(h);
    // Same database, now pointed at another issuer (e.g. stage vs production) with the same properties.id.
    const OTHER = "https://id.other-issuer.test";
    resetOidcVerifiers();
    const h2Env = { ...h.env, OIDC_ISSUER: OTHER };
    const signer = await newSigner("o1");
    h.mock
      .on(`${OTHER}/.well-known/jwks.json`, () => json({ keys: [signer.jwk] }))
      .on(`${OTHER}/token`, async () =>
        json({ access_token: await signToken(signer, accessClaims(h.clock.now, { iss: OTHER }, { email: "noor2@example.com" })), token_type: "bearer" }),
      );
    const jar = new CookieJar();
    const start = await h.app.request("https://desktop.test/auth/oidc/start", {}, h2Env);
    jar.absorb(start);
    const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
    const res = await h.app.request(`https://desktop.test/auth/oidc/callback?code=c&state=${state}`, { headers: { cookie: jar.header() } }, h2Env);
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
    const { res, jar } = await oidcSignIn(h);
    expect(res.status).toBe(403);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'oidc'")).toBeUndefined();
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM login_methods WHERE user_id = ?", existing.userId)!.n).toBe(1);
  });

  it("links to a signed-in account explicitly, then signs in to it", async () => {
    const me = await h.login("dev@example.com");
    const link = await h.postForm("/auth/oidc/link", { csrf_token: me.csrf }, { jar: me.jar });
    const state = new URL(link.headers.get("location")!).searchParams.get("state")!;
    const cb = await h.request(`/auth/oidc/callback?code=c&state=${state}`, { jar: me.jar });
    expect(cb.headers.get("location")).toBe("/account?methods=linked#sign-in-methods");
    const { res } = await oidcSignIn(h);
    expect(res.status).toBe(302);
    expect(h.db.get<{ user_id: string }>("SELECT user_id FROM sessions ORDER BY created_at DESC LIMIT 1")!.user_id).toBe(me.userId);
  });

  it("never stores or logs the service's tokens", async () => {
    const logs: string[] = [];
    for (const k of ["log", "warn", "error", "info"] as const) vi.spyOn(console, k).mockImplementation((...a: unknown[]) => void logs.push(a.join(" ")));
    let issued = "";
    fake.nextAccessToken = async () => (issued = await signToken(fake.signer, accessClaims(h.clock.now)));
    await oidcSignIn(h);
    // A failing sign-in logs only a closed code.
    fake.nextAccessToken = () => signToken(fake.signer, accessClaims(h.clock.now, { aud: "someone-else" }));
    await oidcSignIn(h);
    const dump = JSON.stringify(
      h.db.raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().flatMap((t) => h.db.raw.prepare(`SELECT * FROM "${(t as { name: string }).name}"`).all()),
    );
    expect(dump).not.toContain("REFRESH-SECRET");
    expect(dump).not.toContain(issued.split(".")[2]!);
    expect(logs.join("\n")).not.toContain("REFRESH-SECRET");
    expect(logs.join("\n")).not.toContain("noor");
    expect(logs.join("\n")).toContain("oauth oidc exchange failed: aud");
  });

  it("a fresh sign-in asks the service again and trusts a recent auth_time only", async () => {
    const me = await h.login("dev@example.com");
    const link = await h.postForm("/auth/oidc/link", { csrf_token: me.csrf }, { jar: me.jar });
    await h.request(`/auth/oidc/callback?code=c&state=${new URL(link.headers.get("location")!).searchParams.get("state")}`, { jar: me.jar });
    const page = await (await h.request("/login?reauth=1&next=%2Faccount", { jar: me.jar })).text();
    expect(page).toContain("/auth/oidc/start?redirect_to=%2Faccount&amp;reauth=1");

    fake.nextAccessToken = () => signToken(fake.signer, accessClaims(h.clock.now, { auth_time: Math.floor(h.clock.now / 1000) - 5 }));
    const { start } = await oidcSignIn(h, me.jar, "?reauth=1");
    expect(start.searchParams.get("prompt")).toBe("login");
    expect(start.searchParams.get("max_age")).toBe("0");
    const fresh = h.db.get<{ fresh_auth_at: number | null }>("SELECT fresh_auth_at FROM sessions ORDER BY created_at DESC LIMIT 1")!;
    expect(fresh.fresh_auth_at).toBe(Math.floor(h.clock.now / 1000) * 1000 - 5000);

    // Silent single sign-on: an old auth_time is not fresh.
    h.clock.now += 1000;
    fake.nextAccessToken = () => signToken(fake.signer, accessClaims(h.clock.now));
    await oidcSignIn(h, new CookieJar());
    expect(h.db.get<{ fresh_auth_at: number | null }>("SELECT fresh_auth_at FROM sessions ORDER BY created_at DESC LIMIT 1")!.fresh_auth_at).toBeNull();
  });

  it("Desktop device flow works for an account that only has the sign-in service (no GitHub)", async () => {
    const { deviceKeyThumbprint } = await import("./helpers/harness");
    const { getKeyring, verifySeatJwt } = await import("../src/lib/seat");
    const jkt = await deviceKeyThumbprint();
    const start = (await (await h.postJson("/api/v1/device/start", { device_id: "desk-1", key_thumbprint: jkt })).json()) as { device_code: string; user_code: string };
    // The browser opens /device, is sent to sign in, signs in with the service and comes back.
    const jar = new CookieJar();
    const toLogin = await h.request(`/device?code=${start.user_code}`, { jar });
    const next = new URL(toLogin.headers.get("location")!, "https://desktop.test").searchParams.get("next")!;
    const { res } = await oidcSignIn(h, jar, `?redirect_to=${encodeURIComponent(next)}`);
    expect(res.headers.get("location")).toBe(`/device?code=${start.user_code}`);
    const csrf = h.db.get<{ csrf_token: string }>("SELECT csrf_token FROM sessions ORDER BY created_at DESC LIMIT 1")!.csrf_token;
    expect((await h.postJson("/api/v1/device/approve", { user_code: start.user_code }, { jar, csrf })).status).toBe(200);
    h.clock.now += 5000;
    const polled = (await (await h.postJson("/api/v1/device/poll", { device_code: start.device_code, device_id: "desk-1", key_thumbprint: jkt })).json()) as {
      status: string;
      seat_jwt: string;
    };
    expect(polled.status).toBe("approved");
    const ids = h.db.get<{ user_id: string; account_id: string }>(
      "SELECT m.user_id, a.id AS account_id FROM login_methods m JOIN accounts a ON a.owner_user_id = m.user_id WHERE m.kind = 'oidc'",
    )!;
    const ring = await getKeyring(h.env.SEAT_SIGNING_KEYS_JSON);
    const claims = await verifySeatJwt(polled.seat_jwt, ring.publicKeys, { issuer: "tamma-desktop-id", nowMs: h.clock.now });
    // Brain keys the seat on Tamma's own ids, never a provider id.
    expect(claims).toMatchObject({ sub: ids.user_id, tid: ids.account_id });
    expect(h.db.get("SELECT 1 FROM login_methods WHERE kind = 'github'")).toBeUndefined();
  });

  it("lets Connect forms redirect to the sign-in service (CSP form-action)", async () => {
    const csp = (await h.request("/login")).headers.get("content-security-policy")!;
    const formAction = csp.split("; ").find((d) => d.startsWith("form-action"))!;
    expect(formAction.split(" ")).toEqual(expect.arrayContaining(["'self'", ISSUER, "https://github.com", "https://accounts.google.com"]));
    const bare = await createHarness();
    expect((await bare.request("/login")).headers.get("content-security-policy")).not.toContain(ISSUER);
  });

  it("is hidden and refused when issuer or client id is missing", async () => {
    const bare = await createHarness({ OIDC_ISSUER: ISSUER });
    expect((await bare.request("/auth/oidc/start")).status).toBe(503);
    expect(await (await bare.request("/login")).text()).not.toContain("/auth/oidc/start");
    expect(await (await h.request("/login")).text()).toContain("Continue with Al Ummah Now");
  });

  for (const [name, mutate] of [
    ["wrong audience", { aud: "other-client" }],
    ["audience array", { aud: [CLIENT_ID] }],
    ["wrong issuer", { iss: "https://evil.test" }],
    ["expired beyond leeway", { exp: Math.floor(Date.UTC(2026, 10, 29, 12, 0, 0) / 1000) - 61 }],
    ["refresh-mode token", { mode: "refresh" }],
    ["other subject type", { type: "service" }],
    ["no properties.id", { properties: { email: "x@example.com" } }],
  ] as const) {
    it(`refuses a token with ${name}`, async () => {
      fake.nextAccessToken = () => signToken(fake.signer, { ...accessClaims(h.clock.now), ...mutate });
      const { res, jar } = await oidcSignIn(h);
      expect(res.status).toBe(400);
      expect(jar.get(SESSION_COOKIE)).toBeUndefined();
      expect(h.db.get("SELECT 1 FROM users")).toBeUndefined();
    });
  }

  it("accepts a token expired within the 60 s leeway", async () => {
    fake.nextAccessToken = () => signToken(fake.signer, accessClaims(h.clock.now, { exp: Math.floor(h.clock.now / 1000) - 30 }));
    expect((await oidcSignIn(h)).res.status).toBe(302);
  });
});

describe("OidcVerifier (ES256 + JWKS)", () => {
  const now = Date.UTC(2026, 10, 29, 12, 0, 0);
  let signer: TestSigner;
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

  it("refuses alg none / HS256, a bad signature and a wrong-curve key", async () => {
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
    // The issuer rotates: a new key appears.
    const rotated = await newSigner("k2");
    keys = [signer.jwk, rotated.jwk];
    const t2 = await signToken(rotated, accessClaims(now));
    // Within 30 s of the last read: refused without a fetch.
    expect(await code(v.verify(t2, fetchJwks, now + 10_000))).toBe("unknown_kid");
    expect(calls).toBe(1);
    // After 30 s: one re-read, and the new key works.
    expect(await code(v.verify(t2, fetchJwks, now + 31_000))).toBe("ok");
    expect(calls).toBe(2);
    // A kid that never exists can't make us fetch on every request.
    const stray = await newSigner("k-unknown");
    const t3 = await signToken(stray, accessClaims(now));
    expect(await code(v.verify(t3, fetchJwks, now + 32_000))).toBe("unknown_kid");
    expect(await code(v.verify(t3, fetchJwks, now + 33_000))).toBe("unknown_kid");
    expect(calls).toBe(2);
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
  it("accepts only an https issuer without query, fragment or credentials, and trims the trailing slash", () => {
    expect(normalizeIssuer("https://auth.example.com/")).toBe("https://auth.example.com");
    expect(normalizeIssuer("https://auth.example.com/tenant/tamma")).toBe("https://auth.example.com/tenant/tamma");
    for (const bad of ["http://auth.example.com", "https://u:p@auth.example.com", "https://auth.example.com/?x=1", "https://auth.example.com/#f", "not a url", "", undefined]) {
      expect(normalizeIssuer(bad)).toBeNull();
    }
    expect(oidcConfig({ DB: null as never, OIDC_ISSUER: "https://a.example", OIDC_CLIENT_ID: "" })).toBeNull();
    expect(oidcConfig({ DB: null as never, OIDC_ISSUER: "https://a.example", OIDC_CLIENT_ID: "c" })?.displayName).toBe("your Tamma ID");
  });
});
