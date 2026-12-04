import type { Context } from "hono";

export type Fields = Record<string, unknown>;

export function isFormRequest(c: Context): boolean {
  const ct = (c.req.header("content-type") ?? "").toLowerCase();
  return ct.startsWith("application/x-www-form-urlencoded") || ct.startsWith("multipart/form-data");
}

const MAX_BODY_BYTES = 16 * 1024;

/**
 * Read a JSON object or urlencoded form into a flat record. Size-capped;
 * returns null on malformed input. Browser forms (no-JS progressive
 * enhancement) and JSON API clients share one handler.
 */
export async function readFields(c: Context, maxBytes = MAX_BODY_BYTES): Promise<Fields | null> {
  const len = Number(c.req.header("content-length") ?? "0");
  if (len > maxBytes) return null;
  const text = await c.req.text();
  if (text.length > maxBytes) return null;
  if (isFormRequest(c)) {
    const out: Fields = {};
    for (const [k, v] of new URLSearchParams(text)) out[k] = v;
    return out;
  }
  if (text.length === 0) return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Fields;
  } catch {
    return null;
  }
}

export function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

export function apiError(c: Context, status: 400 | 401 | 403 | 404 | 409 | 429 | 500 | 502 | 503, error: string) {
  return c.json({ error }, status);
}
