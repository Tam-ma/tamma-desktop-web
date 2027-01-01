import { existsSync, statSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseRange } from "../src/routes/video";
import { createHarness } from "./helpers/harness";

const FILE = Uint8Array.from({ length: 100 }, (_, i) => i);
const ASSETS = {
  fetch: async (req: Request) =>
    new URL(req.url).pathname.endsWith(".mp4")
      ? new Response(FILE, { headers: { ETag: '"v1"' } })
      : new Response("missing", { status: 404 }),
};
const get = async (path: string, headers: Record<string, string> = {}) =>
  (await createHarness({ ASSETS })).request(path, { headers });

describe("home page video", () => {
  it("shows the video in the page's language, with its files in the repo", async () => {
    const h = await createHarness();
    for (const locale of ["en", "ar"]) {
      const html = await (await h.request(`/?lang=${locale}`)).text();
      for (const src of [`/video/tamma-desktop-${locale}.mp4`, `/video/poster-${locale}.jpg`]) {
        expect(html).toContain(`"${src}"`);
        expect(existsSync(`public${src}`)).toBe(true);
        // Workers Static Assets refuses files over 25 MiB.
        expect(statSync(`public${src}`).size).toBeLessThan(25 * 1024 * 1024);
      }
    }
  });

  it("answers a range with 206 and only those bytes (Safari needs this)", async () => {
    const res = await get("/video/tamma-desktop-en.mp4", { Range: "bytes=0-1" });
    expect(res.status).toBe(206);
    expect(res.headers.get("content-range")).toBe("bytes 0-1/100");
    expect(res.headers.get("content-type")).toBe("video/mp4");
    expect([...new Uint8Array(await res.arrayBuffer())]).toEqual([0, 1]);
  });

  it("sends the whole file without a range, or when the file changed since", async () => {
    const cases: Record<string, string>[] = [{}, { Range: "bytes=5-9", "If-Range": '"old"' }];
    for (const headers of cases) {
      const res = await get("/video/tamma-desktop-ar.mp4", headers);
      expect(res.status).toBe(200);
      expect(res.headers.get("accept-ranges")).toBe("bytes");
      expect((await res.arrayBuffer()).byteLength).toBe(100);
    }
  });

  it("rejects a range past the end, and unknown files", async () => {
    const past = await get("/video/tamma-desktop-en.mp4", { Range: "bytes=100-" });
    expect(past.status).toBe(416);
    expect(past.headers.get("content-range")).toBe("bytes */100");
    expect((await get("/video/other.mp4")).status).toBe(404);
  });

  it("parses open-ended, suffix and malformed ranges", () => {
    expect(parseRange("bytes=90-", 100)).toEqual({ start: 90, end: 99 });
    expect(parseRange("bytes=-10", 100)).toEqual({ start: 90, end: 99 });
    expect(parseRange("bytes=50-999", 100)).toEqual({ start: 50, end: 99 });
    expect(parseRange("bytes=-0", 100)).toBe("invalid");
    for (const h of [undefined, "bytes=-", "bytes=9-3", "bytes=0-1,5-6", "items=0-1"]) expect(parseRange(h, 100)).toBeNull();
  });
});
