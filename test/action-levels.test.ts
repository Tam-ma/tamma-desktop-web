import { webcrypto } from "node:crypto";
import { beforeEach, describe, expect, it } from "vitest";
import { b64urlEncode, b64urlJson, sha256, sha256B64url, utf8 } from "../src/lib/crypto";
import { FRESH_SIGN_IN_WINDOW_MS } from "../src/lib/action-levels";
import { createHarness, json, type CookieJar, type Harness } from "./helpers/harness";

const ACK = "always-ask-warning/1";
const LOCKED = ["governance.change", "fs.write.agent_permissions", "account.credentials.change"];

interface Device {
  deviceId: string;
  jwt: string;
  pubB64: string;
  sign(payload: string): Promise<string>;
}

interface Person {
  jar: CookieJar;
  csrf: string;
  userId: string;
  accountId: string;
  device: Device;
}

/** Enrol a desktop device for `email` through the real device flow; keys are generated at runtime. */
async function enrol(h: Harness, email: string, deviceId: string): Promise<Person> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as webcrypto.CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const jkt = b64urlEncode(await sha256(raw));
  const start = (await (await h.postJson("/api/v1/device/start", { device_id: deviceId, key_thumbprint: jkt, label: `${email} laptop` })).json()) as {
    device_code: string;
    user_code: string;
  };
  const login = await h.login(email);
  expect((await h.postJson("/api/v1/device/approve", { user_code: start.user_code }, { jar: login.jar, csrf: login.csrf })).status).toBe(200);
  h.clock.now += 6000;
  const polled = (await (await h.postJson("/api/v1/device/poll", { device_code: start.device_code, device_id: deviceId, key_thumbprint: jkt })).json()) as {
    seat_jwt: string;
  };
  return {
    ...login,
    device: {
      deviceId,
      jwt: polled.seat_jwt,
      pubB64: b64urlEncode(raw),
      async sign(payload: string) {
        return b64urlEncode(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, utf8(payload))));
      },
    },
  };
}

let jtiCounter = 0;

async function proofHeaders(h: Harness, d: Device, method: string, path: string, over: Record<string, unknown> = {}): Promise<Record<string, string>> {
  const claims = {
    htm: method,
    htu: path,
    iat_ms: h.clock.now,
    jti: `jti${String(++jtiCounter).padStart(16, "0")}`,
    device_id: d.deviceId,
    ath: await sha256B64url(d.jwt),
    ...over,
  };
  const payload = b64urlJson(claims);
  return {
    authorization: `Bearer ${d.jwt}`,
    "x-tamma-dpop": `${payload}.${await d.sign(payload)}`,
    "x-tamma-device-key": d.pubB64,
  };
}

async function deviceCall(h: Harness, d: Device, method: "GET" | "PUT" | "POST", path: string, body?: unknown, headers?: Record<string, string>) {
  const res = await h.request(path, {
    method,
    headers: { "content-type": "application/json", ...(headers ?? (await proofHeaders(h, d, method, path))) },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return { res, body: (await res.json()) as Record<string, any> };
}

const doc = (override: unknown[] = [], extra: Record<string, unknown> = {}) => ({ matrix_version: 2, override, mcp_label: [], tutorial: null, ...extra });
const put = (h: Harness, d: Device, base: number, document: unknown, extra: Record<string, unknown> = {}) =>
  deviceCall(h, d, "PUT", "/api/v1/action-levels", { base_revision: base, document, ...extra });

/** Ask for a confirmation, approve it in the browser, return the token. */
async function confirmInBrowser(h: Harness, p: Person, base: number, document: unknown) {
  const created = await deviceCall(h, p.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: base, document });
  expect(created.res.status).toBe(200);
  const ref = new URL(created.body.verification_uri_complete as string).searchParams.get("ref")!;
  const approve = await h.postJson("/api/v1/action-levels/confirm/approve", { ref }, { jar: p.jar, csrf: p.csrf });
  return { token: created.body.confirmation_token as string, ref, created: created.body, approve };
}

const events = (h: Harness, accountId: string) =>
  h.db.raw.prepare("SELECT * FROM action_level_events WHERE account_id = ? ORDER BY revision, subject").all(accountId) as Array<Record<string, unknown>>;

describe("action levels: device sync, R1 person-only writes, fresh sign-in", () => {
  let h: Harness;
  let a: Person;

  beforeEach(async () => {
    h = await createHarness();
    h.mock.on("https://brain.test/", () => json({ ok: true }));
    a = await enrol(h, "alice@example.com", "alice-mac");
  });

  it("GET returns an empty document, its revision and the locked ids", async () => {
    const { res, body } = await deviceCall(h, a.device, "GET", "/api/v1/action-levels");
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(body.revision).toBe(0);
    expect(body.document).toMatchObject({ schema: "tamma.action-overrides/1", account: a.accountId, override: [], mcp_label: [], tutorial: null });
    expect(body.matrix).toEqual({ version: 2, acknowledge: ACK, locked: LOCKED });
  });

  it("a tightening write needs no confirmation, bumps the revision and writes an audit event", async () => {
    const { res, body } = await put(h, a.device, 0, doc([{ id: "git.push", level: 80 }]));
    expect(res.status).toBe(200);
    expect(body.revision).toBe(1);
    expect(body.document.override).toEqual([
      { id: "git.push", level: 80, shipped_seen: 60, set_at: new Date(h.clock.now).toISOString(), set_on: "desktop" },
    ]);
    const ev = events(h, a.accountId);
    expect(ev).toHaveLength(1);
    expect(ev[0]).toMatchObject({ kind: "override", subject: "git.push", old_value: null, new_value: "80", revision: 1, set_on: "desktop", device_id: "alice-mac", user_id: a.userId, fresh_auth: 0 });

    // Changing it again records old and new.
    expect((await put(h, a.device, 1, doc([{ id: "git.push", level: 90 }]))).res.status).toBe(200);
    expect(events(h, a.accountId)[1]).toMatchObject({ old_value: "80", new_value: "90", revision: 2 });
  });

  it("a stale base revision returns 409 with the current document", async () => {
    expect((await put(h, a.device, 0, doc([{ id: "git.push", level: 80 }]))).res.status).toBe(200);
    const { res, body } = await put(h, a.device, 0, doc([{ id: "git.commit", level: 50 }]));
    expect(res.status).toBe(409);
    expect(body.error).toBe("stale_revision");
    expect(body.revision).toBe(1);
    expect(body.document.override.map((o: { id: string }) => o.id)).toEqual(["git.push"]);
    expect(events(h, a.accountId)).toHaveLength(1);
  });

  it.each(LOCKED)("refuses any document that names the locked action %s, at any level", async (id) => {
    for (const level of [101, 50]) {
      const { res, body } = await put(h, a.device, 0, doc([{ id, level, acknowledged: ACK }]));
      expect(res.status).toBe(403);
      expect(body).toEqual({ error: "locked_action", id });
    }
    const web = await h.postJson("/api/v1/action-levels/web/set", { revision: 0, id, level: 101, confirmed: true }, { jar: a.jar, csrf: a.csrf });
    expect(web.status).toBe(403);
    expect(await web.json()).toMatchObject({ result: "locked" });
  });

  it("refuses levels outside 1–101", async () => {
    for (const level of [0, 102, 1.5, "50"]) {
      const { res, body } = await put(h, a.device, 0, doc([{ id: "git.push", level }]));
      expect(res.status).toBe(400);
      expect(body).toEqual({ error: "invalid_level", id: "git.push" });
    }
  });

  it("requires the accepted warning to make an always-ask action automatic", async () => {
    const { res, body } = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", {
      base_revision: 0,
      document: doc([{ id: "deploy.production", level: 95 }]),
    });
    expect(res.status).toBe(400);
    expect(body).toEqual({ error: "acknowledgement_required", id: "deploy.production" });
    const old = await put(h, a.device, 0, doc([{ id: "deploy.production", level: 95, acknowledged: "always-ask-warning/0" }]));
    expect(old.body).toEqual({ error: "acknowledgement_required", id: "deploy.production" });
    // An unknown id counts as always-ask unless the client says what it saw.
    expect((await put(h, a.device, 0, doc([{ id: "future.unknown", level: 50 }]))).body).toEqual({
      error: "acknowledgement_required",
      id: "future.unknown",
    });
  });

  it("keeps ids from a newer matrix instead of rejecting them", async () => {
    const future = doc([{ id: "future.rocket.launch", level: 70, shipped_seen: 40 }], { matrix_version: 3 });
    // This server can't tell how strict an unknown action is, so lowering it counts as always-ask → automatic.
    expect((await put(h, a.device, 0, future)).body.error).toBe("confirmation_required");
    const c = await confirmInBrowser(h, a, 0, future);
    expect(c.created.needs_fresh_sign_in).toBe(true);
    const { res, body } = await put(h, a.device, 0, future, { confirmation_token: c.token });
    expect(res.status).toBe(200);
    expect(body.document.matrix_version).toBe(3);
    expect(body.document.override).toMatchObject([{ id: "future.rocket.launch", level: 70, shipped_seen: 40 }]);
    const got = await deviceCall(h, a.device, "GET", "/api/v1/action-levels");
    expect(got.body.document.override[0].id).toBe("future.rocket.launch");
    // A later tightening write from an older client that leaves it alone keeps it untouched, no confirmation needed.
    const kept = await put(h, a.device, 1, doc([{ id: "future.rocket.launch", level: 70, shipped_seen: 40 }, { id: "git.push", level: 80 }]));
    expect(kept.res.status).toBe(200);
    expect(kept.body.document.override[0]).toEqual(body.document.override[0]);
    // Making an unknown action always ask is tightening.
    expect((await put(h, a.device, 2, doc([{ id: "future.other", level: 101 }, ...kept.body.document.override]))).res.status).toBe(200);
  });

  it("refuses a write without the device proof, a replayed proof, or a proof for another path", async () => {
    const path = "/api/v1/action-levels";
    const body = { base_revision: 0, document: doc([{ id: "git.push", level: 80 }]) };
    // Seat token alone.
    const bare = await deviceCall(h, a.device, "PUT", path, body, { authorization: `Bearer ${a.device.jwt}` });
    expect(bare.res.status).toBe(401);
    expect(bare.body.error).toBe("invalid_proof");
    // No token at all.
    expect((await deviceCall(h, a.device, "PUT", path, body, {})).res.status).toBe(401);
    // Proof signed for a different path.
    const wrong = await deviceCall(h, a.device, "PUT", path, body, await proofHeaders(h, a.device, "PUT", "/api/v1/other"));
    expect(wrong.body.error).toBe("invalid_proof");
    // Too old.
    const old = await deviceCall(h, a.device, "PUT", path, body, await proofHeaders(h, a.device, "PUT", path, { iat_ms: h.clock.now - 120_000 }));
    expect(old.body.error).toBe("invalid_proof");
    // Replay.
    const headers = await proofHeaders(h, a.device, "PUT", path);
    expect((await deviceCall(h, a.device, "PUT", path, body, headers)).res.status).toBe(200);
    const replay = await deviceCall(h, a.device, "PUT", path, body, headers);
    expect(replay.res.status).toBe(401);
    expect(replay.body.error).toBe("proof_replayed");
  });

  it("refuses a loosening write that has no confirmation from the person (seat token and device key are not enough)", async () => {
    for (const d of [
      doc([{ id: "git.push", level: 40 }]),
      doc([], { mcp_label: [{ server: "acme-crm", tool: "sync", label: "reads" }] }),
      doc([], { tutorial: { version: 1, tick_ai_mistakes: true, tick_default_level: true, tick_turn_on: true, chosen_level: 75 } }),
    ]) {
      const { res, body } = await put(h, a.device, 0, d);
      expect(res.status).toBe(403);
      expect(body.error).toBe("confirmation_required");
    }
    // A made-up token does not help.
    const fake = await put(h, a.device, 0, doc([{ id: "git.push", level: 40 }]), { confirmation_token: "A".repeat(43) });
    expect(fake.body.error).toBe("confirmation_invalid");
    expect(events(h, a.accountId)).toHaveLength(0);
  });

  it("applies a loosening write after the person clicks Confirm on the web page, once", async () => {
    const d = doc([{ id: "git.push", level: 40 }]);
    const created = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 0, document: d });
    expect(created.body).toMatchObject({ expires_in: 600, interval: 3, needs_fresh_sign_in: false });
    const token = created.body.confirmation_token as string;
    const uri = new URL(created.body.verification_uri_complete as string);
    expect(uri.origin + uri.pathname).toBe("https://desktop.test/action-levels/confirm");
    // Neither secret is stored in the clear.
    expect(h.db.get("SELECT 1 FROM action_level_confirmations WHERE token_hash = ? OR ref_hash = ?", token, uri.searchParams.get("ref")!)).toBeUndefined();

    const poll = async () => (await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations/poll", { confirmation_token: token })).body.status;
    expect(await poll()).toBe("pending");
    expect((await put(h, a.device, 0, d, { confirmation_token: token })).body.error).toBe("confirmation_pending");

    // The confirm page shows the change in plain words.
    const page = await (await h.request(uri.pathname + uri.search, { jar: a.jar })).text();
    expect(page).toContain("git.push: from Tamma&#39;s level (60) to 40");
    expect(page).toContain("alice@example.com laptop");

    // Approve needs CSRF.
    expect((await h.postJson("/api/v1/action-levels/confirm/approve", { ref: uri.searchParams.get("ref") }, { jar: a.jar })).status).toBe(403);
    const ok = await h.postJson("/api/v1/action-levels/confirm/approve", { ref: uri.searchParams.get("ref") }, { jar: a.jar, csrf: a.csrf });
    expect(await ok.json()).toEqual({ status: "approved" });
    expect(await poll()).toBe("approved");

    // The confirmation covers exactly this change.
    const other = await put(h, a.device, 0, doc([{ id: "git.push", level: 20 }]), { confirmation_token: token });
    expect(other.body.error).toBe("confirmation_mismatch");

    const done = await put(h, a.device, 0, d, { confirmation_token: token });
    expect(done.res.status).toBe(200);
    expect(done.body.document.override[0]).toMatchObject({ id: "git.push", level: 40 });
    expect(await poll()).toBe("used");
    expect(events(h, a.accountId)).toEqual([expect.objectContaining({ subject: "git.push", old_value: null, new_value: "40" })]);
  });

  it("a declined confirmation cannot be used", async () => {
    const d = doc([{ id: "git.push", level: 40 }]);
    const created = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 0, document: d });
    const ref = new URL(created.body.verification_uri_complete as string).searchParams.get("ref");
    expect(await (await h.postJson("/api/v1/action-levels/confirm/deny", { ref }, { jar: a.jar, csrf: a.csrf })).json()).toEqual({ status: "denied" });
    expect((await put(h, a.device, 0, d, { confirmation_token: created.body.confirmation_token })).body.error).toBe("confirmation_denied");
  });

  it("needs a fresh sign-in to make an always-ask action automatic from a device, and not for other loosening", async () => {
    h.clock.now += FRESH_SIGN_IN_WINDOW_MS + 60_000; // Alice signed in more than 10 minutes ago.

    // Lowering a non-always-ask action: an older session may confirm.
    const push = doc([{ id: "git.push", level: 40 }]);
    const c1 = await confirmInBrowser(h, a, 0, push);
    expect(c1.created.needs_fresh_sign_in).toBe(false);
    expect(c1.approve.status).toBe(200);
    expect((await put(h, a.device, 0, push, { confirmation_token: c1.token })).res.status).toBe(200);

    // Always-ask → 95: the old session cannot approve.
    const prod = doc([{ id: "git.push", level: 40 }, { id: "deploy.production", level: 95, acknowledged: ACK }]);
    const c2 = await confirmInBrowser(h, a, 1, prod);
    expect(c2.created.needs_fresh_sign_in).toBe(true);
    expect(c2.approve.status).toBe(403);
    expect(await c2.approve.json()).toEqual({ error: "fresh_sign_in_required" });
    const page = await (await h.request(`/action-levels/confirm?ref=${c2.ref}`, { jar: a.jar })).text();
    expect(page).toContain("Sign in again");
    expect(page).toContain("/login?reauth=1");
    expect((await put(h, a.device, 1, prod, { confirmation_token: c2.token })).body.error).toBe("confirmation_pending");

    // Sign in again (same person), then approve.
    const fresh = await h.login("alice@example.com");
    const approve = await h.postJson("/api/v1/action-levels/confirm/approve", { ref: c2.ref }, { jar: fresh.jar, csrf: fresh.csrf });
    expect(approve.status).toBe(200);
    const done = await put(h, a.device, 1, prod, { confirmation_token: c2.token });
    expect(done.res.status).toBe(200);
    expect(events(h, a.accountId).find((e) => e.subject === "deploy.production")).toMatchObject({ new_value: "95", fresh_auth: 1 });
  });

  it("an approved confirmation expires 10 minutes after the device asked", async () => {
    const prod = doc([{ id: "deploy.production", level: 95, acknowledged: ACK }]);
    const c = await confirmInBrowser(h, a, 0, prod);
    expect(c.approve.status).toBe(200);
    h.clock.now += 10 * 60 * 1000 + 1000;
    const late = await put(h, a.device, 0, prod, { confirmation_token: c.token });
    expect(late.res.status).toBe(403);
    expect(late.body.error).toBe("confirmation_invalid");
  });

  it("needs a fresh sign-in on the web for always-ask → automatic, not for other changes", async () => {
    h.clock.now += FRESH_SIGN_IN_WINDOW_MS + 60_000;
    // Other loosening on the web: warning + second confirmation, no fresh sign-in.
    const noConfirm = await h.postJson("/api/v1/action-levels/web/set", { revision: 0, id: "git.push", level: 30 }, { jar: a.jar, csrf: a.csrf });
    expect(noConfirm.status).toBe(403);
    expect(await noConfirm.json()).toMatchObject({ error: "warning_confirmation_required", warnings: ["big_drop"] });
    const saved = await h.postJson("/api/v1/action-levels/web/set", { revision: 0, id: "git.push", level: 30, confirmed: true }, { jar: a.jar, csrf: a.csrf });
    expect(await saved.json()).toEqual({ result: "saved", revision: 1 });

    // Always-ask → automatic.
    const noAck = await h.postJson("/api/v1/action-levels/web/set", { revision: 1, id: "deploy.production", level: 95, confirmed: true }, { jar: a.jar, csrf: a.csrf });
    expect(await noAck.json()).toMatchObject({ error: "acknowledgement_required" });
    const stale = await h.postJson(
      "/api/v1/action-levels/web/set",
      { revision: 1, id: "deploy.production", level: 95, confirmed: true, acknowledged: ACK },
      { jar: a.jar, csrf: a.csrf },
    );
    expect(stale.status).toBe(403);
    expect(await stale.json()).toMatchObject({ error: "fresh_sign_in_required" });

    const fresh = await h.login("alice@example.com");
    const ok = await h.postJson(
      "/api/v1/action-levels/web/set",
      { revision: 1, id: "deploy.production", level: 95, confirmed: true, acknowledged: ACK },
      { jar: fresh.jar, csrf: fresh.csrf },
    );
    expect(await ok.json()).toEqual({ result: "saved", revision: 2 });
    const ev = events(h, a.accountId);
    expect(ev.map((e) => [e.subject, e.set_on, e.fresh_auth])).toEqual([
      ["git.push", "web", 0],
      ["deploy.production", "web", 1],
    ]);

    // Raising it back needs nothing extra, even from the old session's age.
    h.clock.now += FRESH_SIGN_IN_WINDOW_MS + 60_000;
    const back = await h.postJson("/api/v1/action-levels/web/set", { revision: 2, id: "deploy.production", reset: true }, { jar: fresh.jar, csrf: fresh.csrf });
    expect(await back.json()).toEqual({ result: "saved", revision: 3 });
  });

  it("the web form sends warnings to a review page with a second confirmation", async () => {
    const res = await h.postForm("/api/v1/action-levels/web/set", { csrf_token: a.csrf, revision: "0", id: "fs.delete.outside", level: "90" }, { jar: a.jar });
    expect(res.status).toBe(303);
    const loc = res.headers.get("location")!;
    expect(loc).toBe("/account/action-levels/review?id=fs.delete.outside&level=90&revision=0");
    const page = await (await h.request(loc, { jar: a.jar })).text();
    expect(page).toContain("Tamma always asks before this action.");
    expect(page).toContain("touches secrets or deletes things");
    expect(page).toContain(`value="${ACK}"`);
    // Alice just signed in, so the form is offered (no sign-in-again prompt).
    expect(page).not.toContain("/login?reauth=1");
    const saved = await h.postForm(
      "/api/v1/action-levels/web/set",
      { csrf_token: a.csrf, revision: "0", id: "fs.delete.outside", level: "90", acknowledged: ACK, confirmed: "1" },
      { jar: a.jar },
    );
    expect(saved.headers.get("location")).toBe("/account?al=saved#action-levels");
    // Without CSRF nothing is written.
    expect((await h.postForm("/api/v1/action-levels/web/set", { revision: "1", id: "git.push", level: "80" }, { jar: a.jar })).status).toBe(403);
  });

  it("the account page shows levels, the locked actions and the tutorial status", async () => {
    const html = await (await h.request("/account", { jar: a.jar })).text();
    expect(html).toContain('id="action-levels"');
    expect(html).toContain("Not finished yet");
    expect(html).toContain("Locked: always asks");
    expect(html).toContain('aria-label="New level for git.push"');
    expect(html).not.toContain('aria-label="New level for governance.change"');
  });

  it("records tutorial completion with its ticks and choice", async () => {
    const tutorial = { version: 1, tick_ai_mistakes: true, tick_default_level: true, tick_turn_on: true, chosen_level: 60 };
    const missing = await put(h, a.device, 0, doc([], { tutorial: { ...tutorial, tick_default_level: false } }));
    expect(missing.body.error).toBe("invalid_tutorial");
    const c = await confirmInBrowser(h, a, 0, doc([], { tutorial }));
    expect(c.approve.status).toBe(200);
    const done = await put(h, a.device, 0, doc([], { tutorial }), { confirmation_token: c.token });
    expect(done.body.document.tutorial).toEqual({ ...tutorial, completed_at: new Date(h.clock.now).toISOString(), set_on: "desktop" });
    expect(events(h, a.accountId)).toEqual([expect.objectContaining({ kind: "tutorial", new_value: "v1 at 60" })]);
    expect(await (await h.request("/account", { jar: a.jar })).text()).toContain("version 1, starting level 60");
  });

  it("a seat token for account A cannot read or change account B", async () => {
    const b = await enrol(h, "bob@example.com", "bob-pc");
    expect((await put(h, b.device, 0, doc([{ id: "git.push", level: 90 }]))).res.status).toBe(200);

    // A's token only ever reaches A's document.
    const aGet = await deviceCall(h, a.device, "GET", "/api/v1/action-levels");
    expect(aGet.body.document.account).toBe(a.accountId);
    expect(aGet.body.document.override).toEqual([]);
    expect((await put(h, a.device, 0, doc([{ id: "git.commit", level: 50 }]))).res.status).toBe(200);
    const bDoc = await deviceCall(h, b.device, "GET", "/api/v1/action-levels");
    expect(bDoc.body.document.override.map((o: { id: string }) => o.id)).toEqual(["git.push"]);

    // A's seat token with a proof naming B's device id is refused.
    const path = "/api/v1/action-levels";
    const cross = await deviceCall(h, a.device, "GET", path, undefined, await proofHeaders(h, a.device, "GET", path, { device_id: "bob-pc" }));
    expect(cross.res.status).toBe(401);
    expect(cross.body.error).toBe("device_revoked");
    // A's token presented with B's key does not match A's cnf.jkt.
    const mixed = { ...(await proofHeaders(h, b.device, "GET", path)), authorization: `Bearer ${a.device.jwt}` };
    expect((await deviceCall(h, a.device, "GET", path, undefined, mixed)).body.error).toBe("invalid_proof");

    // B's confirmation can't be approved from A's browser, or used by A's device.
    const bConf = await deviceCall(h, b.device, "POST", "/api/v1/action-levels/confirmations", {
      base_revision: 1,
      document: doc([{ id: "git.push", level: 40 }]),
    });
    const ref = new URL(bConf.body.verification_uri_complete as string).searchParams.get("ref");
    expect((await h.postJson("/api/v1/action-levels/confirm/approve", { ref }, { jar: a.jar, csrf: a.csrf })).status).toBe(404);
    await h.postJson("/api/v1/action-levels/confirm/approve", { ref }, { jar: b.jar, csrf: b.csrf });
    const stolen = await put(h, a.device, 1, doc([{ id: "git.push", level: 40 }]), { confirmation_token: bConf.body.confirmation_token });
    expect(stolen.body.error).toBe("confirmation_invalid");
  });

  it("a revoked device can no longer read or write", async () => {
    await h.postJson(`/api/v1/devices/${a.device.deviceId}/revoke`, {}, { jar: a.jar, csrf: a.csrf });
    const { res, body } = await deviceCall(h, a.device, "GET", "/api/v1/action-levels");
    expect(res.status).toBe(401);
    expect(body.error).toBe("device_revoked");
  });

  it("includes the document and its history in the data export", async () => {
    await put(h, a.device, 0, doc([{ id: "git.push", level: 80 }]));
    const exp = (await (await h.request("/api/v1/account/export", { jar: a.jar })).json()) as Record<string, any>;
    expect(exp.action_levels.document.override[0].id).toBe("git.push");
    expect(exp.action_levels.history).toEqual([expect.objectContaining({ subject: "git.push", new_value: "80", set_on: "desktop" })]);
  });
});
