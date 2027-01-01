import { Hono } from "hono";
import type { AppEnv } from "../context";

/**
 * Serves `public/video/*.mp4` with byte ranges. Workers Static Assets answers
 * a Range request with the whole file, and Safari refuses to play a video
 * without a 206, so these paths run through the Worker first
 * (`assets.run_worker_first` in wrangler.jsonc).
 */
const VIDEOS = new Set(["tamma-desktop-en.mp4", "tamma-desktop-ar.mp4"]);

export type ByteRange = { start: number; end: number };

/** One `bytes=` range. null = ignore the header and send everything; "invalid" = 416. */
export function parseRange(header: string | undefined, size: number): ByteRange | null | "invalid" {
  const m = header?.match(/^bytes=(\d*)-(\d*)$/);
  if (!m || (m[1] === "" && m[2] === "")) return null;
  if (m[1] === "") {
    const length = Math.min(Number(m[2]), size);
    return length > 0 ? { start: size - length, end: size - 1 } : "invalid";
  }
  const start = Number(m[1]);
  const end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
  if (m[2] !== "" && Number(m[2]) < start) return null;
  return start < size ? { start, end } : "invalid";
}

export const videoRoutes = new Hono<AppEnv>();

videoRoutes.get("/:file", async (c) => {
  if (!VIDEOS.has(c.req.param("file")) || !c.env.ASSETS) return c.notFound();
  const asset = await c.env.ASSETS.fetch(new Request(new URL(c.req.path, c.req.url)));
  if (!asset.ok) return c.notFound();

  const body = await asset.arrayBuffer();
  const size = body.byteLength;
  const headers: Record<string, string> = {
    "Content-Type": "video/mp4",
    "Accept-Ranges": "bytes",
    "Cache-Control": "public, max-age=3600",
  };
  const etag = asset.headers.get("etag");
  if (etag) headers["ETag"] = etag;

  // If-Range: only continue a download of the same file.
  const ifRange = c.req.header("if-range");
  const range = ifRange && ifRange !== etag ? null : parseRange(c.req.header("range"), size);
  if (range === "invalid") return c.body(null, 416, { ...headers, "Content-Range": `bytes */${size}` });
  if (range === null) return c.body(body, 200, headers);
  return c.body(body.slice(range.start, range.end + 1), 206, {
    ...headers,
    "Content-Range": `bytes ${range.start}-${range.end}/${size}`,
  });
});
