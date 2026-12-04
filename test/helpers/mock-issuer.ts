/**
 * A local stand-in for the OpenAuth sign-in service (Hamza Labs Auth / Al
 * Ummah Auth), matching its wire protocol. Tests never call a real issuer.
 *
 * - `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json`
 * - `GET /authorize` (code + PKCE S256; the "person" is `nextUser`)
 * - `POST /device_authorization`, and `approve`/`deny` stand in for `/activate`
 * - `POST /token`:
 *     authorization_code (PKCE; client_secret by HTTP Basic or form for a
 *       confidential client; exact redirect_uri; single-use code),
 *     urn:ietf:params:oauth:grant-type:device_code (authorization_pending,
 *       slow_down +5 s, access_denied, expired_token, tokens once),
 *     refresh_token (rotates; a used token within 120 s returns the same next
 *       token; reuse after that revokes the whole family: 400 invalid_grant).
 * - Access tokens: ES256 JWT `{ mode, type, properties, jti, aud, iss, sub, iat, exp, auth_time }`
 *   with `sub` a hash of `properties` (so it changes), 900 s lifetime.
 * - Refresh tokens: opaque `<sub>:<uuid>`.
 * - `signSet` / `signLogoutToken`: account events (RFC 8417 SETs, as the
 *   service's account-events delivery signs them) and back-channel logout tokens.
 */
import { webcrypto } from "node:crypto";
import { b64urlEncode, b64urlJson, sha256, utf8 } from "../../src/lib/crypto";
import { json, type MockFetch } from "./harness";

export interface MockClient {
  id: string;
  /** Set = confidential. */
  secret?: string;
  redirectUris: string[];
  grants: Array<"authorization_code" | "refresh_token" | "device_code">;
}

export interface MockUser {
  id: string;
  email: string;
  roles?: string[];
}

export interface Signer {
  kid: string;
  privateKey: webcrypto.CryptoKey;
  jwk: Record<string, unknown>;
}

export async function newSigner(kid: string): Promise<Signer> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as unknown as webcrypto.CryptoKeyPair;
  const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { kid, privateKey: pair.privateKey, jwk: { kty: "EC", crv: "P-256", x: pub.x, y: pub.y, kid, alg: "ES256", use: "sig" } };
}

export async function signJwt(signer: Signer, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  const h = b64urlJson({ alg: "ES256", typ: "JWT", kid: signer.kid, ...header });
  const p = b64urlJson(claims);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer.privateKey, utf8(`${h}.${p}`)));
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

export const DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const ACCESS_TTL_S = 900;
const REFRESH_GRACE_MS = 120_000;
const CODE_TTL_MS = 600_000;

interface CodeRecord {
  clientId: string;
  redirectUri: string;
  challenge: string;
  user: MockUser;
  authTime: number;
  expiresAt: number;
}

interface DeviceRecord {
  clientId: string;
  userCode: string;
  status: "pending" | "approved" | "denied";
  user?: MockUser;
  interval: number;
  lastPollAt: number | null;
  expiresAt: number;
}

interface RefreshRecord {
  family: string;
  clientId: string;
  user: MockUser;
  authTime: number;
  usedAt: number | null;
  next: { access_token: string; refresh_token: string } | null;
}

export class MockIssuer {
  signer!: Signer;
  jwks: Array<Record<string, unknown>> = [];
  readonly clients = new Map<string, MockClient>();
  /** The person who "signs in" at /authorize or /activate. */
  nextUser: MockUser = { id: "user-123", email: "noor@example.com", roles: ["member"] };
  /** Overrides for the next access tokens' claims (to test refusals). */
  claimOverrides: Record<string, unknown> = {};
  /** Seconds before now that the person last actually signed in (silent SSO keeps it old). */
  authAgeS = 3600;
  discoveryDown = false;
  jwksDown = false;
  discoveryOverrides: Record<string, unknown> = {};
  readonly tokenRequests: Array<{ body: URLSearchParams; authorization: string | null }> = [];
  jwksCalls = 0;
  private readonly codes = new Map<string, CodeRecord>();
  private readonly devices = new Map<string, DeviceRecord>();
  private readonly refresh = new Map<string, RefreshRecord>();
  private readonly revokedFamilies = new Set<string>();
  private seq = 0;

  constructor(
    readonly issuer: string,
    private readonly clock: { now: number },
  ) {}

  static async create(issuer: string, clock: { now: number }, mock: MockFetch): Promise<MockIssuer> {
    const m = new MockIssuer(issuer, clock);
    m.signer = await newSigner("k1");
    m.jwks = [m.signer.jwk];
    m.install(mock);
    return m;
  }

  addClient(c: MockClient): this {
    this.clients.set(c.id, c);
    return this;
  }

  private id(prefix: string): string {
    this.seq++;
    return `${prefix}-${this.seq}-${Math.random().toString(16).slice(2, 10)}`;
  }

  private nowS(): number {
    return Math.floor(this.clock.now / 1000);
  }

  private async subOf(props: Record<string, unknown>): Promise<string> {
    const h = await sha256(JSON.stringify(props));
    return `user:${[...h.slice(0, 8)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
  }

  async accessToken(clientId: string, user: MockUser, authTime: number): Promise<string> {
    const properties = { id: user.id, email: user.email, roles: user.roles ?? ["member"], tenantId: "default" };
    const now = this.nowS();
    return signJwt(this.signer, {
      mode: "access",
      type: "user",
      properties,
      jti: this.id("jti"),
      aud: clientId,
      iss: this.issuer,
      sub: await this.subOf(properties),
      iat: now,
      exp: now + ACCESS_TTL_S,
      auth_time: authTime,
      ...this.claimOverrides,
    });
  }

  private async issueTokens(clientId: string, user: MockUser, authTime: number, family = this.id("fam")) {
    const access_token = await this.accessToken(clientId, user, authTime);
    const sub = await this.subOf({ id: user.id });
    const refresh_token = `${sub}:${crypto.randomUUID()}`;
    this.refresh.set(refresh_token, { family, clientId, user, authTime, usedAt: null, next: null });
    return { access_token, token_type: "bearer", expires_in: ACCESS_TTL_S, refresh_token };
  }

  private err(error: string, status = 400, extra: Record<string, unknown> = {}) {
    return json({ error, error_description: error, ...extra }, status);
  }

  /** Client authentication: HTTP Basic or form `client_secret` for a confidential client; none for a public one. */
  private client(body: URLSearchParams, authorization: string | null): MockClient | "invalid_client" | null {
    let id = body.get("client_id");
    let secret = body.get("client_secret");
    if (authorization?.startsWith("Basic ")) {
      const [u, p] = atob(authorization.slice(6)).split(":");
      id = decodeURIComponent((u ?? "").replaceAll("+", " "));
      secret = decodeURIComponent((p ?? "").replaceAll("+", " "));
      if (body.get("client_id") && body.get("client_id") !== id) return "invalid_client";
    }
    const c = id ? this.clients.get(id) : undefined;
    if (!c) return null;
    if (secret !== null && secret !== undefined && c.secret !== secret) return "invalid_client";
    return c;
  }

  /** What the browser gets back from /authorize after the person signs in (a redirect with a code). */
  authorize(url: URL): Response {
    const q = url.searchParams;
    const c = this.clients.get(q.get("client_id") ?? "");
    const redirectUri = q.get("redirect_uri") ?? "";
    if (!c || !c.redirectUris.includes(redirectUri) || q.get("response_type") !== "code") return new Response("bad client", { status: 400 });
    if (q.get("code_challenge_method") !== "S256" || !q.get("code_challenge")) return new Response("pkce", { status: 400 });
    const fresh = q.get("prompt") === "login" || q.get("max_age") === "0";
    const code = this.id("code");
    this.codes.set(code, {
      clientId: c.id,
      redirectUri,
      challenge: q.get("code_challenge")!,
      user: this.nextUser,
      authTime: fresh ? this.nowS() : this.nowS() - this.authAgeS,
      expiresAt: this.clock.now + CODE_TTL_MS,
    });
    const back = new URL(redirectUri);
    back.searchParams.set("code", code);
    back.searchParams.set("state", q.get("state") ?? "");
    return new Response(null, { status: 302, headers: { location: back.toString() } });
  }

  /**
   * A Security Event Token (RFC 8417) as the service's account-events
   * delivery signs it (account-events/set.ts): `typ: secevent+jwt`, `aud` =
   * the subscriber client, `sub_id` iss_sub with the service's user id.
   */
  async signSet(o: {
    aud: string;
    event: string;
    /** The service's user id (`properties.id`); null for an opaque `sub_id` (verification). */
    sub?: string | null;
    seq?: number;
    payload?: Record<string, unknown>;
    jti?: string;
    over?: Record<string, unknown>;
    header?: Record<string, unknown>;
    signer?: Signer;
  }): Promise<string> {
    const now = this.nowS();
    const claims = {
      iss: this.issuer,
      aud: o.aud,
      iat: now,
      jti: o.jti ?? this.id("set"),
      toe: now,
      seq: o.seq ?? 1,
      sub_id: o.sub === null ? { format: "opaque", id: o.aud } : { format: "iss_sub", iss: this.issuer, sub: o.sub ?? this.nextUser.id },
      events: { [o.event]: o.payload ?? {} },
      ...o.over,
    };
    return signJwt(o.signer ?? this.signer, claims, { typ: "secevent+jwt", ...o.header });
  }

  /** An OIDC Back-Channel Logout 1.0 logout token. */
  async signLogoutToken(o: {
    aud: string | string[];
    sub?: string;
    jti?: string;
    over?: Record<string, unknown>;
    header?: Record<string, unknown>;
    signer?: Signer;
  }): Promise<string> {
    const now = this.nowS();
    const claims = {
      iss: this.issuer,
      aud: o.aud,
      iat: now,
      exp: now + 120,
      jti: o.jti ?? this.id("logout"),
      sub: o.sub ?? this.nextUser.id,
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      ...o.over,
    };
    return signJwt(o.signer ?? this.signer, claims, { typ: "logout+jwt", ...o.header });
  }

  approve(userCode: string, user: MockUser = this.nextUser): void {
    for (const d of this.devices.values()) if (d.userCode === userCode) Object.assign(d, { status: "approved", user });
  }

  deny(userCode: string): void {
    for (const d of this.devices.values()) if (d.userCode === userCode) d.status = "denied";
  }

  /** Revoke a refresh family, as a suspension or sign-out at the service would. */
  revokeFamilyOf(refreshToken: string): void {
    const r = this.refresh.get(refreshToken);
    if (r) this.revokedFamilies.add(r.family);
  }

  private install(mock: MockFetch): void {
    const iss = this.issuer;
    mock
      .on(`${iss}/.well-known/openid-configuration`, () =>
        this.discoveryDown
          ? new Response("down", { status: 503 })
          : json({
              issuer: iss,
              authorization_endpoint: `${iss}/authorize`,
              token_endpoint: `${iss}/token`,
              jwks_uri: `${iss}/.well-known/jwks.json`,
              device_authorization_endpoint: `${iss}/device_authorization`,
              userinfo_endpoint: `${iss}/userinfo`,
              revocation_endpoint: `${iss}/token/revoke`,
              code_challenge_methods_supported: ["S256"],
              token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
              grant_types_supported: ["authorization_code", "refresh_token", "client_credentials", DEVICE_CODE_GRANT],
              ...this.discoveryOverrides,
            }),
      )
      .on(`${iss}/.well-known/jwks.json`, () => {
        this.jwksCalls++;
        return this.jwksDown ? new Response("down", { status: 503 }) : json({ keys: this.jwks });
      })
      .on(`${iss}/authorize`, (u) => this.authorize(u))
      .on(`${iss}/device_authorization`, (_u, init) => {
        const body = new URLSearchParams(String(init?.body));
        const c = this.clients.get(body.get("client_id") ?? "");
        if (!c) return this.err("invalid_request");
        if (!c.grants.includes("device_code")) return this.err("unauthorized_client");
        const deviceCode = this.id("dc");
        const userCode = `${this.id("U").slice(-4).toUpperCase()}-WXYZ`;
        this.devices.set(deviceCode, { clientId: c.id, userCode, status: "pending", interval: 5, lastPollAt: null, expiresAt: this.clock.now + 600_000 });
        const complete = new URL(`${iss}/activate`);
        complete.searchParams.set("user_code", userCode);
        return json({
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: `${iss}/activate`,
          verification_uri_complete: complete.toString(),
          expires_in: 600,
          interval: 5,
        });
      })
      .on(`${iss}/token`, async (_u, init) => {
        const body = new URLSearchParams(String(init?.body));
        const authorization = new Headers(init?.headers).get("authorization");
        this.tokenRequests.push({ body, authorization });
        const grant = body.get("grant_type");
        if (grant === "authorization_code") return this.codeGrant(body, authorization);
        if (grant === DEVICE_CODE_GRANT) return this.deviceGrant(body);
        if (grant === "refresh_token") return this.refreshGrant(body, authorization);
        return this.err("unsupported_grant_type");
      });
  }

  private async codeGrant(body: URLSearchParams, authorization: string | null): Promise<Response> {
    const c = this.client(body, authorization);
    if (c === "invalid_client") return this.err("invalid_client", 401);
    const code = body.get("code") ?? "";
    const rec = this.codes.get(code);
    this.codes.delete(code);
    if (!rec || rec.expiresAt <= this.clock.now) return this.err("invalid_grant");
    if (!c || c.id !== rec.clientId) return this.err("unauthorized_client", 403);
    if (body.get("redirect_uri") !== rec.redirectUri) return this.err("invalid_redirect_uri");
    const verifier = body.get("code_verifier");
    if (!verifier) return this.err("invalid_grant");
    if (b64urlEncode(await sha256(verifier)) !== rec.challenge) return this.err("invalid_grant");
    return json(await this.issueTokens(c.id, rec.user, rec.authTime));
  }

  private async deviceGrant(body: URLSearchParams): Promise<Response> {
    const code = body.get("device_code") ?? "";
    const rec = this.devices.get(code);
    if (!rec || rec.clientId !== body.get("client_id")) return this.err("expired_token");
    if (rec.expiresAt <= this.clock.now) {
      this.devices.delete(code);
      return this.err("expired_token");
    }
    if (rec.status === "denied") {
      this.devices.delete(code);
      return this.err("access_denied");
    }
    if (rec.status === "approved" && rec.user) {
      this.devices.delete(code);
      return json(await this.issueTokens(rec.clientId, rec.user, this.nowS()));
    }
    if (rec.lastPollAt !== null && this.clock.now - rec.lastPollAt < rec.interval * 1000) {
      rec.interval += 5;
      rec.lastPollAt = this.clock.now;
      return this.err("slow_down", 400, { interval: rec.interval });
    }
    rec.lastPollAt = this.clock.now;
    return this.err("authorization_pending");
  }

  private async refreshGrant(body: URLSearchParams, authorization: string | null): Promise<Response> {
    const token = body.get("refresh_token") ?? "";
    const rec = this.refresh.get(token);
    if (!rec || this.revokedFamilies.has(rec.family)) return this.err("invalid_grant");
    const c = this.client(body, authorization);
    if (c === "invalid_client") return this.err("invalid_client", 401);
    if (c && c.id !== rec.clientId) return this.err("invalid_grant");
    if (rec.usedAt !== null) {
      // Racing tabs: within the grace window the same next tokens come back.
      if (this.clock.now - rec.usedAt <= REFRESH_GRACE_MS && rec.next) {
        return json({ ...rec.next, token_type: "bearer", expires_in: ACCESS_TTL_S });
      }
      // Reuse: the whole family is revoked.
      this.revokedFamilies.add(rec.family);
      return this.err("invalid_grant");
    }
    rec.usedAt = this.clock.now;
    const next = await this.issueTokens(rec.clientId, rec.user, rec.authTime, rec.family);
    rec.next = { access_token: next.access_token, refresh_token: next.refresh_token };
    return json(next);
  }
}
