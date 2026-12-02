import { webcrypto } from "node:crypto";
import { beforeEach, describe, expect, it } from "vitest";
import { b64urlEncode, b64urlJson, sha256, sha256B64url, utf8 } from "../src/lib/crypto";
import { FRESH_SIGN_IN_WINDOW_MS } from "../src/lib/action-levels";
import { CookieJar, createHarness, json, type Harness } from "./helpers/harness";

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

/** Ask for a confirmation, approve it in the browser, return the token (and the confirm page as the person saw it). */
async function confirmInBrowser(h: Harness, p: Person, base: number, document: unknown) {
  const created = await deviceCall(h, p.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: base, document });
  expect(created.res.status).toBe(200);
  const ref = new URL(created.body.verification_uri_complete as string).searchParams.get("ref")!;
  const page = await (await h.request(`/action-levels/confirm?ref=${ref}`, { jar: p.jar })).text();
  const approve = await h.postJson("/api/v1/action-levels/confirm/approve", { ref }, { jar: p.jar, csrf: p.csrf });
  return { token: created.body.confirmation_token as string, ref, created: created.body, approve, page };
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
      doc([], { mcp_label: [{ server: "acme-crm", tool: "sync", pin: "sha256:aa", label: "reads" }] }),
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

// ---------------------------------------------------------------------------
// Review follow-ups (PR #22).

const session = (h: Harness, email: string) =>
  h.db.get<{ fresh_auth_at: number | null }>(
    "SELECT s.fresh_auth_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = ? ORDER BY s.created_at DESC, s.rowid DESC LIMIT 1",
    email,
  );

const PIN = "sha256:pin-one";
const label = (server: string, tool: string, l: string, pin = PIN) => ({ server, tool, pin, label: l });

describe("action levels: review follow-ups", () => {
  let h: Harness;
  let a: Person;

  beforeEach(async () => {
    h = await createHarness();
    h.mock.on("https://brain.test/", () => json({ ok: true, logged: true }));
    a = await enrol(h, "alice@example.com", "alice-mac");
  });

  it("removing an override for an unknown id counts as loosening and needs a fresh sign-in", async () => {
    // Making a newer-matrix action always ask is tightening.
    expect((await put(h, a.device, 0, doc([{ id: "future.rocket.launch", level: 101 }], { matrix_version: 3 }))).res.status).toBe(200);
    // Removing it may drop it to any shipped level, so it is treated as going down to 1.
    const removed = await put(h, a.device, 1, doc([], { matrix_version: 3 }));
    expect(removed.res.status).toBe(403);
    expect(removed.body).toEqual({ error: "confirmation_required", needs_fresh_sign_in: true });
    const c = await confirmInBrowser(h, a, 1, doc([], { matrix_version: 3 }));
    expect(c.created.needs_fresh_sign_in).toBe(true);
    // The confirm page warns that the action is new to this website.
    expect(c.page).toContain("Some of these actions are new.");
    expect(c.approve.status).toBe(200);
    const done = await put(h, a.device, 1, doc([], { matrix_version: 3 }), { confirmation_token: c.token });
    expect(done.res.status).toBe(200);
    expect(events(h, a.accountId).at(-1)).toMatchObject({ subject: "future.rocket.launch", old_value: "101", new_value: null, fresh_auth: 1 });
  });

  it("lowering an always-ask action further (95 → 1) needs a fresh sign-in; raising it does not", async () => {
    const at95 = doc([{ id: "deploy.production", level: 95, acknowledged: ACK }]);
    const c1 = await confirmInBrowser(h, a, 0, at95);
    expect((await put(h, a.device, 0, at95, { confirmation_token: c1.token })).res.status).toBe(200);

    h.clock.now += FRESH_SIGN_IN_WINDOW_MS + 60_000;
    const at1 = doc([{ id: "deploy.production", level: 1, acknowledged: ACK }]);
    const c2 = await confirmInBrowser(h, a, 1, at1);
    expect(c2.created.needs_fresh_sign_in).toBe(true);
    expect(await c2.approve.json()).toEqual({ error: "fresh_sign_in_required" });
    const web = await h.postJson(
      "/api/v1/action-levels/web/set",
      { revision: 1, id: "deploy.production", level: 1, acknowledged: ACK, confirmed: true },
      { jar: a.jar, csrf: a.csrf },
    );
    expect(await web.json()).toMatchObject({ error: "fresh_sign_in_required" });

    // Raising it (95 → 100) only tightens: no confirmation, no fresh sign-in, on a device or the web.
    expect((await put(h, a.device, 1, doc([{ id: "deploy.production", level: 100, acknowledged: ACK }]))).res.status).toBe(200);
    const webUp = await h.postJson("/api/v1/action-levels/web/set", { revision: 2, id: "deploy.production", level: 100 }, { jar: a.jar, csrf: a.csrf });
    expect(await webUp.json()).toMatchObject({ result: "unchanged" });
  });

  it("the always-ask warning replaces the 'levels below' one, and shows only for entries that loosen", async () => {
    const res = await h.postJson("/api/v1/action-levels/web/set", { revision: 0, id: "deploy.production", level: 50 }, { jar: a.jar, csrf: a.csrf });
    expect(await res.json()).toMatchObject({ error: "acknowledgement_required", warnings: ["always_ask"] });

    const at50 = doc([{ id: "deploy.production", level: 50, acknowledged: ACK }]);
    const c1 = await confirmInBrowser(h, a, 0, at50);
    expect((await put(h, a.device, 0, at50, { confirmation_token: c1.token })).res.status).toBe(200);
    // Raise deploy.production and lower git.push in one change: only git.push warns.
    const mixed = doc([{ id: "deploy.production", level: 90, acknowledged: ACK }, { id: "git.push", level: 40 }]);
    const created = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 1, document: mixed });
    const ref = new URL(created.body.verification_uri_complete as string).searchParams.get("ref");
    const page = await (await h.request(`/action-levels/confirm?ref=${ref}`, { jar: a.jar })).text();
    expect(page).not.toContain("Tamma always asks before this action.");
    expect(page).toContain("20 levels below");
  });

  it("MCP labels: keyed on server + tool + pin, '/' can't collide, and loosening needs a confirmation", async () => {
    expect((await put(h, a.device, 0, doc([], { mcp_label: [{ server: "acme", tool: "t", label: "reads" }] }))).body).toEqual({
      error: "invalid_mcp_label",
      detail: "pin is required",
    });

    // Unlabelled → "can delete things" is looser than unclassified.
    const first = doc([], { mcp_label: [label("@acme/crm", "read_item", "deletes")] });
    expect((await put(h, a.device, 0, first)).body.error).toBe("confirmation_required");
    const c = await confirmInBrowser(h, a, 0, first);
    expect(c.page).toContain("MCP tool read_item on @acme/crm: from &quot;no label&quot; to &quot;can delete things&quot;");
    expect((await put(h, a.device, 0, first, { confirmation_token: c.token })).res.status).toBe(200);

    // "can delete things" → "only reads" loosens.
    expect((await put(h, a.device, 1, doc([], { mcp_label: [label("@acme/crm", "read_item", "reads")] }))).body.error).toBe("confirmation_required");
    // Moving the label to ("@acme", "crm/read_item") is a different tool, not a rename.
    const swapped = await put(h, a.device, 1, doc([], { mcp_label: [label("@acme", "crm/read_item", "deletes")] }));
    expect(swapped.body.error).toBe("confirmation_required");
    // The same tool with a new pin is a different tool too.
    expect((await put(h, a.device, 1, doc([], { mcp_label: [label("@acme/crm", "read_item", "deletes", "sha256:pin-two")] }))).body.error).toBe(
      "confirmation_required",
    );
    // Both "/" spellings can be stored side by side (no false duplicate).
    const both = doc([], { mcp_label: [label("@acme/crm", "read_item", "deletes"), label("@acme", "crm/read_item", "deletes")] });
    const cb = await confirmInBrowser(h, a, 1, both);
    const stored = await put(h, a.device, 1, both, { confirmation_token: cb.token });
    expect(stored.res.status).toBe(200);
    expect(stored.body.document.mcp_label).toHaveLength(2);
    // Removing a label only makes Tamma ask more.
    const removed = await put(h, a.device, 2, doc([], { mcp_label: [label("@acme", "crm/read_item", "deletes")] }));
    expect(removed.res.status).toBe(200);
    expect(events(h, a.accountId).at(-1)).toMatchObject({ kind: "mcp_label", subject: JSON.stringify(["@acme/crm", "read_item", PIN]), new_value: null });
  });

  it("a used confirmation can't be replayed on a later PUT", async () => {
    const d = doc([{ id: "git.push", level: 40 }]);
    const c = await confirmInBrowser(h, a, 0, d);
    expect((await put(h, a.device, 0, d, { confirmation_token: c.token })).res.status).toBe(200);
    const again = await put(h, a.device, 1, doc([{ id: "git.push", level: 40 }, { id: "git.commit", level: 10 }]), { confirmation_token: c.token });
    expect(again.res.status).toBe(403);
    expect(again.body.error).toBe("confirmation_used");
  });

  it("a committed write is reported as saved even if another write lands right after it", async () => {
    const d = doc([{ id: "git.push", level: 40 }]);
    const c = await confirmInBrowser(h, a, 0, d);
    const batch = h.db.batch.bind(h.db);
    h.db.batch = async (stmts) => {
      const out = await batch(stmts);
      // Another device's write commits before this request finishes.
      h.db.raw.prepare("UPDATE action_level_docs SET revision = revision + 1, write_id = 'other' WHERE account_id = ?").run(a.accountId);
      return out;
    };
    const done = await put(h, a.device, 0, d, { confirmation_token: c.token });
    h.db.batch = batch;
    expect(done.res.status).toBe(200);
    expect(done.body).toMatchObject({ changed: true, revision: 1 });
    const poll = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations/poll", { confirmation_token: c.token });
    expect(poll.body.status).toBe("used");
  });

  it("an expired confirmation polls as expired, not as not found", async () => {
    const created = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", {
      base_revision: 0,
      document: doc([{ id: "git.push", level: 40 }]),
    });
    h.clock.now += 11 * 60 * 1000;
    // A new request runs the cleanup; the expired one is kept for a day.
    await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 0, document: doc([{ id: "git.push", level: 30 }]) });
    const poll = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations/poll", { confirmation_token: created.body.confirmation_token });
    expect(poll.body).toEqual({ status: "expired" });
  });

  it("expired requests don't count toward the pending limit", async () => {
    for (let i = 0; i < 5; i++) {
      const r = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", {
        base_revision: 0,
        document: doc([{ id: "git.push", level: 40 - i }]),
      });
      expect(r.res.status).toBe(200);
    }
    const full = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 0, document: doc([{ id: "git.push", level: 20 }]) });
    expect(full.res.status).toBe(429);
    h.clock.now += 11 * 60 * 1000;
    const after = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 0, document: doc([{ id: "git.push", level: 20 }]) });
    expect(after.res.status).toBe(200);
  });

  it("only the person whose device asked can answer the request", async () => {
    const created = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", {
      base_revision: 0,
      document: doc([{ id: "git.push", level: 40 }]),
    });
    const ref = new URL(created.body.verification_uri_complete as string).searchParams.get("ref");
    h.db.raw.prepare("UPDATE action_level_confirmations SET user_id = 'usr_someone_else'").run();
    expect((await h.postJson("/api/v1/action-levels/confirm/approve", { ref }, { jar: a.jar, csrf: a.csrf })).status).toBe(404);
  });

  it("accepts a whole document larger than the default 16 KB body cap", async () => {
    const many = Array.from({ length: 400 }, (_, i) => ({ id: `future.action.number${String(i).padStart(4, "0")}`, level: 101 }));
    const { res, body } = await put(h, a.device, 0, doc(many, { matrix_version: 3 }));
    expect(JSON.stringify({ base_revision: 0, document: doc(many) }).length).toBeGreaterThan(16 * 1024);
    expect(res.status).toBe(200);
    expect(body.document.override).toHaveLength(400);
  });

  it("the confirm and review pages can't be framed and aren't cached", async () => {
    const created = await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", {
      base_revision: 0,
      document: doc([{ id: "git.push", level: 40 }]),
    });
    const ref = new URL(created.body.verification_uri_complete as string).searchParams.get("ref");
    for (const path of [`/action-levels/confirm?ref=${ref}`, "/account/action-levels/review?id=git.push&level=30&revision=0"]) {
      const res = await h.request(path, { jar: a.jar });
      expect(res.status).toBe(200);
      expect(res.headers.get("x-frame-options")).toBe("DENY");
      expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
      expect(res.headers.get("content-security-policy")).toContain("form-action 'self'");
    }
  });

  it("deleting the account deletes the document, its history and pending confirmations", async () => {
    expect((await put(h, a.device, 0, doc([{ id: "git.push", level: 80 }]))).res.status).toBe(200);
    await deviceCall(h, a.device, "POST", "/api/v1/action-levels/confirmations", { base_revision: 1, document: doc([{ id: "git.push", level: 40 }]) });
    const count = (table: string) => h.db.get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table} WHERE account_id = ?`, a.accountId)!.n;
    expect([count("action_level_docs"), count("action_level_events"), count("action_level_confirmations")]).toEqual([1, 1, 1]);
    const res = await h.postJson("/api/v1/account/delete", { confirm_email: "alice@example.com" }, { jar: a.jar, csrf: a.csrf });
    expect(res.status).toBe(200);
    expect([count("action_level_docs"), count("action_level_events"), count("action_level_confirmations")]).toEqual([0, 0, 0]);
  });
});

// ---------------------------------------------------------------------------
// Fresh sign-in: only an email link or a verified recent Google login counts.

async function googleKey(kid: string) {
  const pair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as unknown as webcrypto.CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    jwk: { kid, kty: "RSA", alg: "RS256", use: "sig", n: jwk.n, e: jwk.e },
    async sign(claims: Record<string, unknown>, headerKid = kid) {
      const head = b64urlJson({ alg: "RS256", kid: headerKid, typ: "JWT" });
      const body = b64urlJson(claims);
      const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, utf8(`${head}.${body}`)));
      return `${head}.${body}.${b64urlEncode(sig)}`;
    },
  };
}

describe("fresh sign-in", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await createHarness();
  });

  async function googleSignIn(idToken: string | undefined, reauth = false) {
    h.mock
      .on("https://oauth2.googleapis.com/token", () => json({ access_token: "ya29", ...(idToken ? { id_token: idToken } : {}) }))
      .on("https://openidconnect.googleapis.com/v1/userinfo", () => json({ sub: "1098", email: "ada@example.org", email_verified: true, name: "Ada" }));
    const jar = new CookieJar();
    const start = await h.request(`/auth/google/start?redirect_to=%2Faccount${reauth ? "&reauth=1" : ""}`, { jar });
    const loc = new URL(start.headers.get("location")!);
    const res = await h.request(`/auth/google/callback?code=c&state=${loc.searchParams.get("state")}`, { jar });
    expect(res.status).toBe(302);
    return { loc, fresh: session(h, "ada@example.org")!.fresh_auth_at };
  }

  it("Google: a fresh sign-in needs a verified id_token with a recent auth_time", async () => {
    const key = await googleKey("kid-1");
    const other = await googleKey("kid-1");
    h.mock.on("https://www.googleapis.com/oauth2/v3/certs", () => json({ keys: [key.jwk] }));
    const nowS = Math.floor(h.clock.now / 1000);
    const claims = { iss: "https://accounts.google.com", aud: "g-client", sub: "1098", iat: nowS, exp: nowS + 3600, auth_time: nowS - 30 };

    // The re-auth link asks Google for the password again.
    const good = await googleSignIn(await key.sign(claims), true);
    expect(good.loc.searchParams.get("prompt")).toBe("login");
    expect(good.loc.searchParams.get("max_age")).toBe("0");
    expect(good.fresh).toBe((nowS - 30) * 1000);

    // Picking an account Google is already signed in to (old auth_time) is not fresh.
    const plain = await googleSignIn(await key.sign({ ...claims, auth_time: nowS - 3600 }));
    expect(plain.loc.searchParams.get("prompt")).toBe("select_account");
    expect(plain.fresh).toBeNull();

    for (const bad of [
      await key.sign({ ...claims, aud: "someone-else" }),
      await key.sign({ ...claims, sub: "9999" }),
      await key.sign({ ...claims, iss: "https://evil.example" }),
      await key.sign({ ...claims, exp: nowS - 3600 }),
      await key.sign({ iss: claims.iss, aud: claims.aud, sub: claims.sub, iat: nowS, exp: nowS + 3600 }), // no auth_time
      await other.sign(claims), // not signed by Google's key
      undefined,
    ]) {
      expect((await googleSignIn(bad, true)).fresh).toBeNull();
    }
  });

  it("GitHub never gives a fresh sign-in, and isn't offered for one", async () => {
    h.mock
      .on("https://github.com/login/oauth/access_token", () => json({ access_token: "gho_test" }))
      .on("https://api.github.com/user/emails", () => json([{ email: "octo@example.com", primary: true, verified: true }]))
      .on("https://api.github.com/user", () => json({ id: 4242, login: "octo" }));
    const jar = new CookieJar();
    const start = await h.request("/auth/github/start?redirect_to=%2Faccount&reauth=1", { jar });
    const state = new URL(start.headers.get("location")!).searchParams.get("state");
    expect((await h.request(`/auth/github/callback?code=c&state=${state}`, { jar })).status).toBe(302);
    expect(session(h, "octo@example.com")!.fresh_auth_at).toBeNull();

    const page = await (await h.request("/login?reauth=1&next=%2Faccount", { jar })).text();
    expect(page).not.toContain("/auth/github/start");
    expect(page).toContain("/auth/google/start?redirect_to=%2Faccount&amp;reauth=1");
    expect(page).toContain("Email me a sign-in link");
    expect(page).toContain("octo@example.com");
  });

  it("email: the re-auth link goes to the person's own address and comes back without a loop", async () => {
    const a = await h.login("alice@example.com");
    expect(session(h, "alice@example.com")!.fresh_auth_at).toBe(h.clock.now);
    h.clock.now += FRESH_SIGN_IN_WINDOW_MS + 60_000;

    // Needs CSRF, since it acts for the signed-in person.
    const noCsrf = await h.postForm("/auth/magic-link/start", { reauth: "1", redirect_to: "/account" }, { jar: a.jar });
    expect(noCsrf.status).toBe(403);

    const before = h.email.sent.length;
    const res = await h.postForm(
      "/auth/magic-link/start",
      { csrf_token: a.csrf, reauth: "1", email: "mallory@example.com", redirect_to: "/account#action-levels" },
      { jar: a.jar },
    );
    expect(res.status).toBe(303);
    const loc = res.headers.get("location")!;
    expect(loc).toBe("/login?sent=1&reauth=1&next=%2Faccount%23action-levels");
    // The "check your email" page renders instead of bouncing back to `next`.
    expect((await h.request(loc, { jar: a.jar })).status).toBe(200);
    expect(h.email.sent.slice(before).map((m) => m.to)).toEqual(["alice@example.com"]);

    const link = new URL(h.email.sent.at(-1)!.link);
    const sentAt = h.clock.now;
    // Clicked 5 minutes later: the fresh window starts when the link was sent, not when it was used.
    h.clock.now += 5 * 60 * 1000;
    expect((await h.request(link.pathname + link.search, { jar: a.jar })).status).toBe(302);
    expect(session(h, "alice@example.com")!.fresh_auth_at).toBe(sentAt);
  });
});
