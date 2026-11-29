import { webcrypto } from "node:crypto";
import { createApp } from "../../src/index";
import type { Env } from "../../src/env";
import { b64urlEncode, sha256 } from "../../src/lib/crypto";
import { MemoryEmailSink } from "../../src/lib/email";
import { TestD1 } from "./d1";

export const T0 = Date.UTC(2026, 10, 29, 12, 0, 0);

export interface TestKey {
  kid: string;
  public_key_b64url: string;
  private_key_b64url: string;
}

export async function generateSeatKey(kid: string): Promise<TestKey> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as webcrypto.CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return { kid, public_key_b64url: jwk.x!, private_key_b64url: jwk.d! };
}

export function keyringJson(active: TestKey, grace: TestKey[] = []): string {
  return JSON.stringify({
    active_kid: active.kid,
    keys: [active, ...grace.map((g) => ({ kid: g.kid, public_key_b64url: g.public_key_b64url }))],
  });
}

/** base64url(SHA-256(raw Ed25519 public key)) — tamma-brain `key_thumbprint`. */
export async function deviceKeyThumbprint(): Promise<string> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as webcrypto.CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return b64urlEncode(await sha256(raw));
}

export type FetchHandler = (url: URL, init: RequestInit | undefined) => Response | Promise<Response>;

export class MockFetch {
  readonly calls: Array<{ url: string; init: RequestInit | undefined }> = [];
  private readonly routes: Array<{ prefix: string; handler: FetchHandler }> = [];
  on(prefix: string, handler: FetchHandler): this {
    this.routes.unshift({ prefix, handler });
    return this;
  }
  readonly fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    this.calls.push({ url: url.href, init });
    // Longest matching prefix wins (later registrations win ties).
    const route = this.routes
      .filter((r) => url.href.startsWith(r.prefix))
      .sort((a, b) => b.prefix.length - a.prefix.length)[0];
    if (!route) return new Response("unmocked", { status: 599 });
    return route.handler(url, init);
  }) as typeof fetch;
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export class CookieJar {
  private readonly cookies = new Map<string, string>();
  absorb(res: Response): void {
    for (const sc of res.headers.getSetCookie()) {
      const [pair, ...attrs] = sc.split(";");
      const eq = pair!.indexOf("=");
      const name = pair!.slice(0, eq).trim();
      const value = pair!.slice(eq + 1).trim();
      const expired = attrs.some((a) => a.trim().toLowerCase() === "max-age=0") || value === "";
      if (expired) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  get(name: string): string | undefined {
    return this.cookies.get(name);
  }
  set(name: string, value: string): void {
    this.cookies.set(name, value);
  }
  header(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

export interface Harness {
  app: ReturnType<typeof createApp>;
  env: Env;
  db: TestD1;
  mock: MockFetch;
  email: MemoryEmailSink;
  clock: { now: number };
  key: TestKey;
  request(path: string, init?: RequestInit & { jar?: CookieJar }): Promise<Response>;
  postJson(path: string, body: unknown, opts?: { jar?: CookieJar; csrf?: string; headers?: Record<string, string> }): Promise<Response>;
  postForm(path: string, body: Record<string, string>, opts?: { jar?: CookieJar }): Promise<Response>;
  /** Sign in via magic link; returns the jar and the session's CSRF token. */
  login(email?: string): Promise<{ jar: CookieJar; csrf: string; userId: string; accountId: string }>;
}

export async function createHarness(envOverrides: Partial<Env> = {}): Promise<Harness> {
  const db = new TestD1();
  const mock = new MockFetch();
  const email = new MemoryEmailSink();
  const clock = { now: T0 };
  const key = await generateSeatKey("seat-test-1");
  const env: Env = {
    DB: db,
    ENVIRONMENT: "test",
    PUBLIC_ORIGIN: "https://desktop.test",
    SESSION_SECRET: "test-session-secret-0123456789abcdef0123456789",
    SEAT_SIGNING_KEYS_JSON: keyringJson(key),
    GITHUB_CLIENT_ID: "gh-client",
    GITHUB_CLIENT_SECRET: "gh-secret",
    GOOGLE_CLIENT_ID: "g-client",
    GOOGLE_CLIENT_SECRET: "g-secret",
    STRIPE_SECRET_KEY: "sk_test_dummy",
    STRIPE_WEBHOOK_SECRET: "whsec_test_dummy",
    STRIPE_PRICE_PRO: "price_pro",
    STRIPE_PRICE_TEAM: "price_team",
    TAMMA_BRAIN_URL: "https://brain.test",
    TAMMA_BRAIN_ADMIN_TOKEN: "brain-admin-test",
    ...envOverrides,
  };
  const app = createApp({ fetch: mock.fetch, now: () => clock.now, emailSender: email });

  const request: Harness["request"] = async (path, init = {}) => {
    const { jar, ...rest } = init;
    const headers = new Headers(rest.headers);
    if (jar && jar.header()) headers.set("cookie", jar.header());
    const res = await app.request(`https://desktop.test${path}`, { ...rest, headers }, env);
    jar?.absorb(res);
    return res;
  };

  const h: Harness = {
    app,
    env,
    db,
    mock,
    email,
    clock,
    key,
    request,
    postJson: (path, body, opts = {}) =>
      request(path, {
        method: "POST",
        body: JSON.stringify(body),
        headers: {
          "content-type": "application/json",
          ...(opts.csrf ? { "x-csrf-token": opts.csrf } : {}),
          ...opts.headers,
        },
        ...(opts.jar ? { jar: opts.jar } : {}),
      }),
    postForm: (path, body, opts = {}) =>
      request(path, {
        method: "POST",
        body: new URLSearchParams(body).toString(),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        ...(opts.jar ? { jar: opts.jar } : {}),
      }),
    async login(addr = "dev@example.com") {
      const jar = new CookieJar();
      const before = email.sent.length;
      const res = await h.postJson("/auth/magic-link/start", { email: addr });
      if (res.status !== 200) throw new Error(`magic-link start failed: ${res.status}`);
      const link = new URL(email.sent[before]!.link);
      const verify = await request(link.pathname + link.search, { jar });
      if (verify.status !== 302) throw new Error(`magic-link verify failed: ${verify.status}`);
      const row = db.get<{ csrf_token: string; user_id: string; account_id: string }>(
        "SELECT s.csrf_token, s.user_id, s.account_id FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = ? ORDER BY s.created_at DESC LIMIT 1",
        addr,
      )!;
      return { jar, csrf: row.csrf_token, userId: row.user_id, accountId: row.account_id };
    },
  };
  return h;
}
