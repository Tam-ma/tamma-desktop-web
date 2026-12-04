import { beforeEach, describe, expect, it } from "vitest";
import { b64urlJson } from "../src/lib/crypto";
import { processErasureJobs } from "../src/lib/erasure";
import { discover, OidcDiscoveryError, resetOidcVerifiers } from "../src/lib/oidc";
import { JWKS_REFETCH_MIN_MS, MAX_EVENT_AGE_S, OidcTokenError, OidcVerifier } from "../src/lib/oidc-jwt";
import { SESSION_COOKIE } from "../src/lib/session";
import { EVENT_URIS } from "../src/routes/oidc-events";
import { CookieJar, createHarness, deviceKeyThumbprint, json, type Harness } from "./helpers/harness";
import { MockIssuer, newSigner } from "./helpers/mock-issuer";

// A local issuer only: never a real one.
const ISSUER = "https://id.issuer.test";
const CLIENT_ID = "tamma-desktop-web";
const DESKTOP_ID = "tamma-desktop";
const CALLBACK = "https://desktop.test/auth/oidc/callback";

interface Brain {
  revoke: Array<Record<string, unknown>>;
  erase: Array<Record<string, unknown>>;
  eraseStatus: number;
  revokeStatus: number;
}

async function setup(env: Record<string, string> = {}) {
  resetOidcVerifiers();
  const h = await createHarness({ OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: CLIENT_ID, OIDC_DESKTOP_CLIENT_ID: DESKTOP_ID, ...env });
  const issuer = await MockIssuer.create(ISSUER, h.clock, h.mock);
  issuer
    .addClient({ id: CLIENT_ID, redirectUris: [CALLBACK], grants: ["authorization_code", "refresh_token"] })
    .addClient({ id: DESKTOP_ID, redirectUris: [], grants: ["device_code", "refresh_token"] });
  const brain: Brain = { revoke: [], erase: [], eraseStatus: 200, revokeStatus: 200 };
  h.mock.on("https://brain.test/v1/devices/revoke", (_u, init) => {
    brain.revoke.push(JSON.parse(String(init?.body)));
    return brain.revokeStatus >= 300 ? json({ error: "down" }, brain.revokeStatus) : json({ revoked: true });
  });
  h.mock.on("https://brain.test/v1/seats/erase", (_u, init) => {
    brain.erase.push(JSON.parse(String(init?.body)));
    return brain.eraseStatus >= 300 ? json({ erased: false }, brain.eraseStatus) : json({ erased: true, logged: true });
  });
  return { h, issuer, brain };
}

async function webSignIn(h: Harness, issuer: MockIssuer, jar = new CookieJar()) {
  const start = await h.request("/auth/oidc/start", { jar });
  const back = issuer.authorize(new URL(start.headers.get("location")!));
  const cb = new URL(back.headers.get("location")!);
  const res = await h.request(cb.pathname + cb.search, { jar });
  return { res, jar };
}

const nowS = (h: Harness) => Math.floor(h.clock.now / 1000);

describe("account events from the sign-in service (RFC 8935)", () => {
  let h: Harness;
  let issuer: MockIssuer;
  let brain: Brain;
  let jkt: string;

  beforeEach(async () => {
    ({ h, issuer, brain } = await setup());
    jkt = await deviceKeyThumbprint();
  });

  const exchange = async (deviceId = "desk-1", key = jkt) => {
    const token = await issuer.accessToken(DESKTOP_ID, issuer.nextUser, nowS(h));
    return h.postJson("/api/v1/device/oidc/exchange", { access_token: token, device_id: deviceId, key_thumbprint: key });
  };
  const deliver = (token: string, type = "application/secevent+jwt") =>
    h.request("/auth/oidc/events", { method: "POST", headers: { "content-type": type }, body: token });
  const deviceRefresh = (refresh_token: string) =>
    h.postJson("/api/v1/token/refresh", { refresh_token, device_id: "desk-1", key_thumbprint: jkt });
  const userId = () => h.db.get<{ user_id: string }>("SELECT user_id FROM login_methods WHERE kind = 'oidc'")!.user_id;
  const disabled = () => h.db.get<{ disabled_at: number | null }>("SELECT disabled_at FROM login_methods WHERE kind = 'oidc'")!.disabled_at !== null;

  /** A person signed in on the web and on one Desktop device. */
  async function signedInEverywhere() {
    const { jar } = await webSignIn(h, issuer);
    expect(jar.get(SESSION_COOKIE)).toBeTruthy();
    const res = await exchange();
    expect(res.status).toBe(200);
    const body = (await res.json()) as { refresh_token: string };
    return { jar, refresh: body.refresh_token };
  }

  it("account-disabled ends web sessions, Desktop devices and device refresh at once, and keeps the Brain seat", async () => {
    const { jar, refresh } = await signedInEverywhere();
    const uid = userId();
    const res = await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, payload: { reason: "deleted" } }));
    expect(res.status).toBe(202);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?", uid)!.n).toBe(0);
    const dev = h.db.get<{ revoked_at: number | null; refresh_token_hash: string | null }>("SELECT revoked_at, refresh_token_hash FROM desktop_devices WHERE device_id = 'desk-1'")!;
    expect(dev.revoked_at).not.toBeNull();
    expect(dev.refresh_token_hash).toBeNull();
    expect((await deviceRefresh(refresh)).status).toBe(401);
    expect(brain.revoke).toEqual([expect.objectContaining({ device_id: "desk-1" })]);
    // A suspension is not a deletion: the person's Brain seat and data stay.
    expect(brain.erase).toHaveLength(0);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);
    // The old browser session is gone.
    expect((await h.request("/api/v1/me", { jar })).status).toBe(401);
    // And the identity is blocked: no sign-in, no Desktop exchange.
    const again = await webSignIn(h, issuer);
    expect(again.res.status).toBe(403);
    expect(again.jar.get(SESSION_COOKIE)).toBeUndefined();
    const ex = await exchange("desk-2");
    expect(ex.status).toBe(403);
    expect(await ex.json()).toEqual({ error: "account_disabled" });
  });

  it("account-purged erases the Brain seat; when the Brain is down the cron finishes it", async () => {
    await signedInEverywhere();
    brain.eraseStatus = 503;
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.purged }))).status).toBe(202);
    expect(h.db.get("SELECT erase_seat FROM erasure_jobs")).toEqual({ erase_seat: 1 });
    expect(brain.erase).toHaveLength(1);
    brain.eraseStatus = 200;
    await processErasureJobs(h.env, h.mock.fetch, h.clock.now + 3_600_000);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);
    expect(brain.erase).toHaveLength(2);
  });

  it("account-disabled retries only the device revocations that failed, never a seat erase", async () => {
    await signedInEverywhere();
    brain.revokeStatus = 503;
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, seq: 1 }))).status).toBe(202);
    expect(h.db.get("SELECT erase_seat, device_ids, brain_done, last_error FROM erasure_jobs")).toEqual({
      erase_seat: 0,
      device_ids: '["desk-1"]',
      brain_done: 0,
      last_error: "brain_revoke",
    });
    // The person is re-enabled and signs in again before the retry: it still never erases.
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.enabled, seq: 2 }))).status).toBe(202);
    brain.revokeStatus = 200;
    await processErasureJobs(h.env, h.mock.fetch, h.clock.now + 3_600_000);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);
    expect(brain.revoke.map((r) => r.device_id)).toEqual(["desk-1", "desk-1"]);
    expect(brain.erase).toHaveLength(0);
  });

  it("applies the identity change and the revocation together: a failed batch leaves both for the retry", async () => {
    const { jar } = await signedInEverywhere();
    const token = await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, seq: 3 });
    const db = h.env.DB as unknown as { batch: (s: unknown[]) => Promise<unknown> };
    const real = db.batch.bind(db);
    db.batch = async () => {
      db.batch = real;
      throw new Error("D1 unavailable");
    };
    expect((await deliver(token)).status).toBe(503);
    expect(disabled()).toBe(false);
    expect(h.db.get<{ events_seq: number | null }>("SELECT events_seq FROM login_methods WHERE kind = 'oidc'")!.events_seq).toBeNull();
    expect((await h.request("/api/v1/me", { jar })).status).toBe(200);
    // The service sends the same event again: now everything is applied.
    expect((await deliver(token)).status).toBe(202);
    expect(disabled()).toBe(true);
    expect((await h.request("/api/v1/me", { jar })).status).toBe(401);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM desktop_devices WHERE revoked_at IS NULL")!.n).toBe(0);
  });

  it("keeps a used token id a second past the last moment its iat is accepted", async () => {
    await signedInEverywhere();
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.verification, sub: null }))).status).toBe(202);
    const row = h.db.get<{ expires_at: number }>("SELECT expires_at FROM device_proof_jtis WHERE jti LIKE 'set:%'")!;
    expect(row.expires_at).toBe((nowS(h) + MAX_EVENT_AGE_S + 1) * 1000);
  });

  it("refuses an event with no subject without spending its token id", async () => {
    const token = await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, over: { sub_id: { format: "opaque", id: "x" } } });
    expect((await deliver(token)).status).toBe(400);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM device_proof_jtis WHERE jti LIKE 'set:%'")!.n).toBe(0);
  });

  it("answers 400 for an unknown kid read just now, 503 while the re-read waits", async () => {
    await signedInEverywhere();
    const stray = await newSigner("k-stray");
    // The JWKS was read for the sign-in moments ago: the re-read waits (try again later).
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, signer: stray }))).status).toBe(503);
    h.clock.now += JWKS_REFETCH_MIN_MS + 1000;
    // Read again now, and still unknown: refused for good.
    const res = await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, signer: stray }));
    expect(res.status).toBe(400);
    expect(disabled()).toBe(false);
  });

  it("ignores an older event; account-enabled clears the block", async () => {
    await signedInEverywhere();
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, seq: 5 }))).status).toBe(202);
    expect(disabled()).toBe(true);
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.enabled, seq: 4 }))).status).toBe(202);
    expect(disabled()).toBe(true);
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.enabled, seq: 6 }))).status).toBe(202);
    expect(disabled()).toBe(false);
    // A late redelivery of the disable (new jti, old seq) changes nothing.
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, seq: 5 }))).status).toBe(202);
    expect(disabled()).toBe(false);
    expect((await webSignIn(h, issuer)).res.status).toBe(302);
    // The revoked device id stays revoked; a new one enrolls.
    expect((await exchange("desk-3")).status).toBe(200);
  });

  it("refuses bad tokens with 400 and changes nothing", async () => {
    await signedInEverywhere();
    const other = await newSigner("k1");
    const base = { aud: CLIENT_ID, event: EVENT_URIS.disabled };
    const cases: Array<[string, string, string?]> = [
      [await issuer.signSet({ ...base, over: { iss: "https://evil.test" } }), "invalid_issuer"],
      [await issuer.signSet({ ...base, aud: "someone-else" }), "invalid_audience"],
      [await issuer.signSet({ ...base, signer: other }), "invalid_key"],
      [await issuer.signSet({ ...base, header: { typ: "JWT" } }), "invalid_request"],
      [await issuer.signSet({ ...base, event: "https://example.test/unknown" }), "invalid_request"],
      [await issuer.signSet({ ...base, over: { iat: nowS(h) + 3600 } }), "invalid_request"],
      [await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h)), "invalid_request"],
      [await issuer.signLogoutToken({ aud: CLIENT_ID }), "invalid_request"],
      [await issuer.signSet(base), "invalid_request", "application/jwt"],
      ["not-a-jwt", "invalid_request"],
    ];
    for (const [token, err, type] of cases) {
      const res = await deliver(token, type);
      expect(res.status, err).toBe(400);
      expect(((await res.json()) as { err: string }).err).toBe(err);
    }
    expect(disabled()).toBe(false);
    expect(brain.erase).toHaveLength(0);
  });

  it("uses each event once: a replay is refused", async () => {
    await signedInEverywhere();
    const token = await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.enabled, seq: 1 });
    expect((await deliver(token)).status).toBe(202);
    const again = await deliver(token);
    expect(again.status).toBe(400);
    expect(await again.json()).toMatchObject({ err: "invalid_request", description: "replayed" });
  });

  it("accepts and ignores events about someone with no account here, verification and export requests", async () => {
    await signedInEverywhere();
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled, sub: "someone-else" }))).status).toBe(202);
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.verification, sub: null }))).status).toBe(202);
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.exportRequested, payload: { export_id: "x1" } }))).status).toBe(202);
    expect(disabled()).toBe(false);
    expect(brain.erase).toHaveLength(0);
  });

  it("OIDC_EVENTS_CLIENT_ID sets the events audience", async () => {
    ({ h, issuer, brain } = await setup({ OIDC_EVENTS_CLIENT_ID: "tamma-events" }));
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.enabled }))).status).toBe(400);
    expect((await deliver(await issuer.signSet({ aud: "tamma-events", event: EVENT_URIS.enabled }))).status).toBe(202);
  });

  it("answers 503 (try again) while the JWKS is down", async () => {
    issuer.jwksDown = true;
    expect((await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled }))).status).toBe(503);
  });

  it("refuses a JWKS redirect even when its body contains the signing key", async () => {
    const url = `${ISSUER}/.well-known/jwks.json`;
    h.mock.on(url, () => Response.json({ keys: issuer.jwks }, { status: 302, headers: { Location: "https://other.test/jwks" } }));

    const res = await deliver(await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled }));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "temporarily_unavailable" });
    expect(h.mock.calls).toMatchObject([
      { url: `${ISSUER}/.well-known/openid-configuration`, init: { redirect: "manual" } },
      { url, init: { redirect: "manual" } },
    ]);
  });

  it("device refresh is refused while the identity is disabled (the fallback)", async () => {
    const { refresh } = await signedInEverywhere();
    h.db.raw.prepare("UPDATE login_methods SET disabled_at = ? WHERE kind = 'oidc'").run(h.clock.now);
    const res = await deviceRefresh(refresh);
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "account_disabled" });
  });

  it("is off (404) until an issuer is configured", async () => {
    const bare = await createHarness();
    expect((await bare.request("/auth/oidc/events", { method: "POST", headers: { "content-type": "application/secevent+jwt" }, body: "x" })).status).toBe(404);
    expect((await bare.postForm("/auth/oidc/backchannel-logout", { logout_token: "x" })).status).toBe(404);
  });
});

describe("back-channel logout (OIDC Back-Channel Logout 1.0)", () => {
  let h: Harness;
  let issuer: MockIssuer;
  let brain: Brain;
  let jkt: string;

  beforeEach(async () => {
    ({ h, issuer, brain } = await setup());
    jkt = await deviceKeyThumbprint();
  });

  const logout = (logout_token: string) => h.postForm("/auth/oidc/backchannel-logout", { logout_token });

  async function signedInEverywhere() {
    const { jar } = await webSignIn(h, issuer);
    const token = await issuer.accessToken(DESKTOP_ID, issuer.nextUser, nowS(h));
    expect((await h.postJson("/api/v1/device/oidc/exchange", { access_token: token, device_id: "desk-1", key_thumbprint: jkt })).status).toBe(200);
    return jar;
  }

  it("ends sessions and devices, revokes them at the Brain and keeps the seat, without blocking the next sign-in", async () => {
    const jar = await signedInEverywhere();
    const res = await logout(await issuer.signLogoutToken({ aud: CLIENT_ID }));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect((await h.request("/api/v1/me", { jar })).status).toBe(401);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM desktop_devices WHERE revoked_at IS NULL")!.n).toBe(0);
    expect(brain.revoke).toEqual([expect.objectContaining({ device_id: "desk-1" })]);
    // A sign-out never erases the person's Brain data, now or on a retry.
    expect(brain.erase).toHaveLength(0);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM erasure_jobs")!.n).toBe(0);
    expect((await webSignIn(h, issuer)).res.status).toBe(302);
  });

  it("reads the form whatever the case of its Content-Type", async () => {
    await signedInEverywhere();
    const token = await issuer.signLogoutToken({ aud: CLIENT_ID });
    const res = await h.request("/auth/oidc/backchannel-logout", {
      method: "POST",
      headers: { "content-type": "Application/X-WWW-Form-URLEncoded" },
      body: new URLSearchParams({ logout_token: token }).toString(),
    });
    expect(res.status).toBe(200);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM desktop_devices WHERE revoked_at IS NULL")!.n).toBe(0);
  });

  it("matches properties.id over sub, and accepts the Desktop client as audience", async () => {
    await signedInEverywhere();
    const token = await issuer.signLogoutToken({ aud: [DESKTOP_ID], sub: "user:hash", over: { properties: { id: "user-123" } } });
    expect((await logout(token)).status).toBe(200);
    expect(brain.revoke).toHaveLength(1);
    expect(brain.erase).toHaveLength(0);
  });

  it("refuses bad tokens with 400 and changes nothing", async () => {
    await signedInEverywhere();
    const other = await newSigner("k1");
    const bad = [
      await issuer.signLogoutToken({ aud: CLIENT_ID, over: { iss: "https://evil.test" } }),
      await issuer.signLogoutToken({ aud: "someone-else" }),
      await issuer.signLogoutToken({ aud: CLIENT_ID, signer: other }),
      await issuer.signLogoutToken({ aud: CLIENT_ID, over: { nonce: "n-1" } }),
      await issuer.signLogoutToken({ aud: CLIENT_ID, over: { events: {} } }),
      await issuer.signLogoutToken({ aud: CLIENT_ID, over: { iat: nowS(h) + 3600 } }),
      await issuer.signSet({ aud: CLIENT_ID, event: "http://schemas.openid.net/event/backchannel-logout" }),
      await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h)),
    ];
    for (const t of bad) expect((await logout(t)).status).toBe(400);
    expect(brain.erase).toHaveLength(0);
    // Replay: the second use of a good token is refused.
    const good = await issuer.signLogoutToken({ aud: CLIENT_ID });
    expect((await logout(good)).status).toBe(200);
    expect((await logout(good)).status).toBe(400);
    expect((await h.postJson("/auth/oidc/backchannel-logout", { logout_token: good })).status).toBe(400);
  });
});

describe("the three token kinds can't pass as one another", () => {
  it("access tokens, SETs and logout tokens are each refused by the other checks", async () => {
    const h = await createHarness();
    const issuer = await MockIssuer.create(ISSUER, h.clock, h.mock);
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    const f = h.mock.fetch;
    const now = h.clock.now;
    const code = async (p: Promise<unknown>) => {
      try {
        await p;
        return "ok";
      } catch (e) {
        return e instanceof OidcTokenError ? e.code : "other";
      }
    };
    const access = await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h));
    const set = await issuer.signSet({ aud: CLIENT_ID, event: EVENT_URIS.disabled });
    const lo = await issuer.signLogoutToken({ aud: CLIENT_ID });
    expect(await code(v.verify(access, f, now))).toBe("ok");
    expect(await code(v.verifySet(set, f, now, CLIENT_ID))).toBe("ok");
    expect(await code(v.verifyLogoutToken(lo, f, now, [CLIENT_ID]))).toBe("ok");
    expect(await code(v.verify(set, f, now))).toBe("typ");
    expect(await code(v.verify(lo, f, now))).toBe("typ");
    expect(await code(v.verifySet(access, f, now, CLIENT_ID))).toBe("typ");
    expect(await code(v.verifySet(lo, f, now, CLIENT_ID))).toBe("typ");
    expect(await code(v.verifyLogoutToken(access, f, now, [CLIENT_ID]))).toBe("typ");
    expect(await code(v.verifyLogoutToken(set, f, now, [CLIENT_ID]))).toBe("typ");
    // A logout token typed as a plain JWT still needs the logout event.
    const plain = await issuer.signLogoutToken({ aud: CLIENT_ID, header: { typ: "JWT" }, over: { events: { [EVENT_URIS.disabled]: {} } } });
    expect(await code(v.verifyLogoutToken(plain, f, now, [CLIENT_ID]))).toBe("event");
  });
});

describe("access-token checks (review fixes)", () => {
  let h: Harness;
  let issuer: MockIssuer;
  beforeEach(async () => {
    ({ h, issuer } = await setup());
  });
  const code = async (p: Promise<unknown>) => {
    try {
      await p;
      return "ok";
    } catch (e) {
      return e instanceof OidcTokenError ? e.code : e instanceof OidcDiscoveryError ? e.code : "other";
    }
  };

  it("refuses RS256, a future or non-numeric nbf, and a future iat", async () => {
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    const good = await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h));
    const [, p, s] = good.split(".");
    expect(await code(v.verify(`${b64urlJson({ alg: "RS256", kid: "k1" })}.${p}.${s}`, h.mock.fetch, h.clock.now))).toBe("alg");
    for (const [over, want] of [
      [{ nbf: nowS(h) + 3600 }, "exp"],
      [{ nbf: "soon" }, "exp"],
      [{ iat: nowS(h) + 3600 }, "iat"],
      [{ iat: "now" }, "iat"],
    ] as const) {
      issuer.claimOverrides = over;
      const t = await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h));
      expect(await code(v.verify(t, h.mock.fetch, h.clock.now)), JSON.stringify(over)).toBe(want);
    }
  });

  it("does not re-read a failed JWKS until the re-fetch interval has passed", async () => {
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    const t = await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h));
    issuer.jwksDown = true;
    expect(await code(v.verify(t, h.mock.fetch, h.clock.now))).toBe("jwks_unavailable");
    expect(issuer.jwksCalls).toBe(1);
    issuer.jwksDown = false;
    expect(await code(v.verify(t, h.mock.fetch, h.clock.now + 1000))).toBe("jwks_unavailable");
    expect(issuer.jwksCalls).toBe(1);
    expect(await code(v.verify(t, h.mock.fetch, h.clock.now + JWKS_REFETCH_MIN_MS + 1))).toBe("ok");
    expect(issuer.jwksCalls).toBe(2);
  });

  it("refuses an oversized JWKS or discovery document", async () => {
    const big = JSON.stringify({ keys: [], pad: "x".repeat(70 * 1024) });
    h.mock.on(`${ISSUER}/.well-known/jwks.json`, () => new Response(big, { headers: { "content-type": "application/json" } }));
    const v = new OidcVerifier(ISSUER, CLIENT_ID);
    const t = await issuer.accessToken(CLIENT_ID, issuer.nextUser, nowS(h));
    expect(await code(v.verify(t, h.mock.fetch, h.clock.now))).toBe("jwks_unavailable");
    resetOidcVerifiers();
    issuer.discoveryOverrides = { pad: "x".repeat(70 * 1024) };
    expect(await code(discover(ISSUER, h.mock.fetch, h.clock.now))).toBe("discovery_unavailable");
  });
});

describe("Desktop exchange uses the token before anything else (review fix)", () => {
  let h: Harness;
  let issuer: MockIssuer;
  let jkt: string;
  beforeEach(async () => {
    ({ h, issuer } = await setup());
    jkt = await deviceKeyThumbprint();
  });
  const exchange = (access_token: string, device_id = "desk-1", key = jkt) =>
    h.postJson("/api/v1/device/oidc/exchange", { access_token, device_id, key_thumbprint: key });

  it("a used token replayed after the account was deleted creates no account", async () => {
    const token = await issuer.accessToken(DESKTOP_ID, issuer.nextUser, nowS(h));
    expect((await exchange(token)).status).toBe(200);
    h.db.raw.prepare("DELETE FROM users").run();
    const again = await exchange(token, "desk-2");
    expect(again.status).toBe(401);
    expect(await again.json()).toEqual({ error: "token_used" });
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM users")!.n).toBe(0);
    expect(h.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM login_methods")!.n).toBe(0);
  });

  it("a token refused on a device conflict is spent: it can't probe another device id", async () => {
    expect((await exchange(await issuer.accessToken(DESKTOP_ID, issuer.nextUser, nowS(h)))).status).toBe(200);
    const token = await issuer.accessToken(DESKTOP_ID, issuer.nextUser, nowS(h));
    const conflict = await exchange(token, "desk-1", await deviceKeyThumbprint());
    expect(await conflict.json()).toEqual({ status: "denied", reason: "device_key_conflict" });
    expect((await exchange(token, "desk-9")).status).toBe(401);
  });

  it("stores the email normalized", async () => {
    issuer.nextUser = { id: "user-777", email: "  Mixed.Case@Example.COM " };
    expect((await exchange(await issuer.accessToken(DESKTOP_ID, issuer.nextUser, nowS(h)))).status).toBe(200);
    expect(h.db.get<{ email: string }>("SELECT email FROM login_methods WHERE subject = 'user-777'")!.email).toBe("mixed.case@example.com");
  });
});

describe("fresh sign-in offers only this issuer's identity (review fix)", () => {
  it("an OIDC method at another issuer doesn't offer the service on the fresh sign-in page", async () => {
    const { h } = await setup();
    const me = await h.login("noor@example.com");
    h.db.raw
      .prepare("INSERT INTO login_methods (id, user_id, kind, issuer, subject, email, verified_at, created_at) VALUES ('lm_x', ?, 'oidc', 'https://id.old-issuer.test', 'u-1', NULL, ?, ?)")
      .run(me.userId, h.clock.now, h.clock.now);
    const page = await (await h.request("/login?reauth=1&next=%2Faccount", { jar: me.jar })).text();
    expect(page).not.toContain("/auth/oidc/start");
    const account = await (await h.request("/account", { jar: me.jar })).text();
    expect(account).toContain('action="/auth/oidc/link"');
  });
});

