import { describe, expect, it } from "vitest";
import { createHarness, deviceKeyThumbprint } from "./helpers/harness";

describe("website & portal pages", () => {
  it("renders the landing page with downloads, free vs Tamma AI, and the separate SaaS link", async () => {
    const h = await createHarness({ TAMMA_SAAS_URL: "https://saas.example" });
    const res = await h.request("/");
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain('<html lang="en" dir="ltr"');
    for (const p of ["macos-arm64", "macos-x64", "windows-x64", "linux-x64"]) expect(html).toContain(`data-platform="${p}"`);
    expect(html).toContain("What the early preview does today");
    expect(html).toContain("writes tests first");
    expect(html).toContain("Tamma AI");
    expect(html).toContain('href="https://saas.example"');
    expect(html).toContain("separate product");
    expect(html).toContain("Tamma SaaS: coming soon");
    expect(html).toContain("which AI tools and models you have set up");
    // Old demo-data media and claims we must not make.
    expect(html).not.toContain("/media/");
    for (const banned of ["failover", "Pool ", "orc tokens", "code stays on your machine", "Shared team context", "switch-back"]) {
      expect(html).not.toContain(banned);
    }
    expect(html).toContain('scripts/install.sh');
    expect(html).not.toContain("$0");
  });

  it("tells Mac users how to open an unsigned download, in English and Arabic", async () => {
    const h = await createHarness();
    const en = await (await h.request("/?lang=en")).text();
    expect(en).toContain("click Done");
    expect(en).toContain("Open Anyway");
    const ar = await (await h.request("/?lang=ar")).text();
    expect(ar).toContain("«الفتح على أي حال»");
    // v0.1.72 and later no longer open with "is damaged", so nobody needs the Terminal command.
    for (const html of [en, ar]) expect(html).not.toContain("com.apple.quarantine");
  });

  it("tells people who update about old versions and the macOS key question, in English and Arabic", async () => {
    const h = await createHarness();
    const en = await (await h.request("/?lang=en")).text();
    expect(en).toContain("Versions 0.1.68 and older can no longer use Tamma AI");
    expect(en).toContain("Choose Always Allow.");
    const ar = await (await h.request("/?lang=ar")).text();
    expect(ar).toContain("0.1.68");
    expect(ar).toContain("«السماح دائمًا»");
  });

  it("redirects /download?platform=... to canonical GitHub release assets", async () => {
    const h = await createHarness();
    const cases: [string, string][] = [
      ["macos-arm64", "https://github.com/Tam-ma/tamma-desktop/releases/latest/download/TammaDesktop-macos-arm64.dmg"],
      ["macos-x64", "https://github.com/Tam-ma/tamma-desktop/releases/latest/download/TammaDesktop-macos-x64.dmg"],
      ["windows-x64", "https://github.com/Tam-ma/tamma-desktop/releases/latest/download/TammaDesktop-windows-x64-setup.exe"],
      ["linux-x64", "https://github.com/Tam-ma/tamma-desktop/releases/latest/download/TammaDesktop-linux-x64.AppImage"],
    ];
    for (const [platform, expected] of cases) {
      const res = await h.request(`/download?platform=${platform}`);
      expect(res.status).toBe(302);
      expect(res.headers.get("location")).toBe(expected);
    }
    const fallback = await h.request("/download?platform=unknown");
    expect(fallback.status).toBe(302);
    expect(fallback.headers.get("location")).toBe("https://github.com/Tam-ma/tamma-desktop/releases/latest");
  });

  it("shows Coming soon instead of checkout when billing isn't configured", async () => {
    const off = await createHarness({ STRIPE_SECRET_KEY: "", STRIPE_PRICE_PRO: "" });
    const offHtml = await (await off.request("/pricing")).text();
    expect(offHtml).toContain("Coming soon");
    expect(offHtml).toContain("Tamma AI Lite");
    expect(offHtml).not.toContain("Sign in to upgrade");
    expect(offHtml).not.toContain("/api/v1/billing/checkout");

    const on = await createHarness({ STRIPE_SECRET_KEY: "sk_test_x", STRIPE_PRICE_PRO: "price_x" });
    const onHtml = await (await on.request("/pricing")).text();
    expect(onHtml).toContain("Sign in to upgrade");
    expect(onHtml).toContain("Tamma AI Lite");
    expect(onHtml).not.toContain("Paid Tamma AI Pro plans are coming soon");
  });

  it("switches to Arabic RTL via ?lang=ar and remembers it in a cookie", async () => {
    const h = await createHarness();
    const res = await h.request("/pricing?lang=ar");
    const html = await res.text();
    expect(html).toContain('<html lang="ar" dir="rtl"');
    expect(html).toContain("الخطط");
    expect(html).toContain("Tamma AI Pro");
    expect(res.headers.getSetCookie().some((c) => c.startsWith("tdw_lang=ar"))).toBe(true);
    const again = await h.request("/login", { headers: { cookie: "tdw_lang=ar" } });
    expect(await again.text()).toContain('dir="rtl"');
    // Accept-Language fallback.
    const al = await h.request("/", { headers: { "accept-language": "ar-EG,ar;q=0.9" } });
    expect(await al.text()).toContain('lang="ar"');
  });

  it("language toggle link can never become protocol-relative", async () => {
    const h = await createHarness();
    const html = await (await h.request("/.//evil.com")).text();
    const href = html.match(/href="([^"]*lang=ar[^"]*)"/)?.[1];
    expect(href).toBeDefined();
    expect(href!.startsWith("//")).toBe(false);
  });

  it("honours the theme cookie (Quiet Studio light/dark)", async () => {
    const h = await createHarness();
    expect(await (await h.request("/", { headers: { cookie: "tdw_theme=dark" } })).text()).toContain('data-theme="dark"');
    expect(await (await h.request("/")).text()).toContain('data-theme="system"');
  });

  it("login page lists configured providers and magic link", async () => {
    const h = await createHarness();
    const html = await (await h.request("/login?next=%2Fdevice%3Fcode%3DBCDF-GHJK")).text();
    expect(html).toContain('href="/auth/github/start?redirect_to=%2Fdevice%3Fcode%3DBCDF-GHJK"');
    expect(html).toContain("/auth/google/start");
    expect(html).toContain('action="/auth/magic-link/start"');
    const noGoogle = await createHarness({ GOOGLE_CLIENT_ID: undefined });
    expect(await (await noGoogle.request("/login")).text()).not.toContain("/auth/google/start");
  });

  it("/device redirects anonymous users to login with the code preserved", async () => {
    const h = await createHarness();
    const res = await h.request("/device?code=bcdf-ghjk");
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/login?next=%2Fdevice%3Fcode%3DBCDF-GHJK");
  });

  it("/device escapes the device label (no stored XSS) and shows approve/deny with CSRF", async () => {
    const h = await createHarness();
    const jkt = await deviceKeyThumbprint();
    const start = (await (await h.postJson("/api/v1/device/start", { device_id: "dev-1", key_thumbprint: jkt, label: '<script>alert("x")</script>' })).json()) as { user_code: string };
    const { jar, csrf } = await h.login();
    const html = await (await h.request(`/device?code=${start.user_code}`, { jar })).text();
    expect(html).not.toContain("<script>alert");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain('action="/api/v1/device/approve"');
    expect(html).toContain('action="/api/v1/device/deny"');
    expect(html).toContain(`value="${csrf}"`);
    // No-JS form approve.
    const form = await h.postForm("/api/v1/device/approve", { user_code: start.user_code, csrf_token: csrf }, { jar });
    expect(form.status).toBe(303);
    expect(form.headers.get("location")).toBe("/device?result=approved");
    expect(await (await h.request("/device?result=approved", { jar })).text()).toContain("Device approved");
    // Unknown code shows a friendly notice.
    expect(await (await h.request("/device?code=ZZZZ-ZZZZ", { jar })).text()).toContain("invalid, expired");
  });

  it("/account requires a session and shows plan, billing and devices", async () => {
    const h = await createHarness();
    expect((await h.request("/account")).headers.get("location")).toBe("/login?next=%2Faccount");
    const { jar, accountId } = await h.login("me@example.com");
    let html = await (await h.request("/account", { jar })).text();
    expect(html).toContain("me@example.com");
    expect(html).toContain('data-tier="free"');
    expect(html).toContain("Lite (included)");
    expect(html).not.toContain("Not included");
    expect(html).toContain('href="/pricing"');
    expect(html).toContain("No devices connected yet");
    h.db.raw.prepare("UPDATE accounts SET seat_tier = 'pro', tamma_ai_enabled = 1, stripe_customer_id = 'cus_1' WHERE id = ?").run(accountId);
    html = await (await h.request("/account?lang=ar", { jar })).text();
    expect(html).toContain('dir="rtl"');
    expect(html).toContain("Tamma AI Pro");
    expect(html).toContain("مفعّل");
    expect(html).toContain('action="/api/v1/billing/portal"');

    // Beta program copy still shows for free accounts while BETA_PROGRAM=on.
    const betaH = await createHarness({ BETA_PROGRAM: "on" });
    const betaUser = await betaH.login("beta-page@example.com");
    const betaHtml = await (await betaH.request("/account", { jar: betaUser.jar })).text();
    expect(betaHtml).toContain("Included free during the beta");
  });

  it("sets security headers and returns JSON 404s under /api", async () => {
    const h = await createHarness();
    const res = await h.request("/");
    expect(res.headers.get("content-security-policy")).toContain("script-src 'self'");
    expect(res.headers.get("content-security-policy")).toContain("media-src 'self'");
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    const api = await h.request("/api/v1/nope");
    expect(api.status).toBe(404);
    expect(await api.json()).toEqual({ error: "not_found" });
    expect((await h.request("/nope")).status).toBe(404);
  });
});
