/**
 * Minimal Stripe client over Workers `fetch` (no SDK) + webhook signature
 * verification with Web Crypto HMAC-SHA256.
 */
import { ctEqual, hmacSha256, toHex } from "./crypto";

export const SIGNATURE_TOLERANCE_SECONDS = 300;

/**
 * Verify a `Stripe-Signature` header (`t=<unix>,v1=<hex>[,v1=<hex>...]`)
 * against the raw request body. Rejects timestamps outside ±5 minutes.
 */
export async function verifyStripeSignature(
  rawBody: string,
  header: string | undefined,
  secret: string,
  nowMs: number,
  toleranceSeconds = SIGNATURE_TOLERANCE_SECONDS,
): Promise<boolean> {
  if (!header || header.length > 2048 || !secret) return false;
  let timestamp: number | null = null;
  const v1: string[] = [];
  for (const part of header.split(",")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === "t") {
      const n = Number(v);
      if (Number.isInteger(n) && n > 0) timestamp = n;
    } else if (k === "v1" && v.length === 64) {
      v1.push(v);
    }
  }
  if (timestamp === null || v1.length === 0) return false;
  if (Math.abs(nowMs / 1000 - timestamp) > toleranceSeconds) return false;
  const expected = toHex(await hmacSha256(secret, `${timestamp}.${rawBody}`));
  let match = false;
  for (const sig of v1) match = ctEqual(sig, expected) || match;
  return match;
}

/** Test/helper: produce a valid header for `rawBody` at `timestampSec`. */
export async function signStripePayload(rawBody: string, secret: string, timestampSec: number): Promise<string> {
  return `t=${timestampSec},v1=${toHex(await hmacSha256(secret, `${timestampSec}.${rawBody}`))}`;
}

export class StripeError extends Error {
  constructor(readonly status: number) {
    super(`stripe responded ${status}`);
  }
}

/** POST form-encoded params to the Stripe API. */
export async function stripePost<T>(
  fetchImpl: typeof fetch,
  secretKey: string,
  path: string,
  params: Record<string, string>,
  idempotencyKey?: string,
): Promise<T> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${secretKey}`,
    "Content-Type": "application/x-www-form-urlencoded",
  };
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
  const res = await fetchImpl(`https://api.stripe.com${path}`, {
    method: "POST",
    headers,
    body: new URLSearchParams(params),
  });
  if (!res.ok) throw new StripeError(res.status);
  return (await res.json()) as T;
}

/**
 * DELETE a Stripe object (used for erasing a customer on account deletion;
 * Stripe cancels the customer's subscriptions immediately). A 404 means it is
 * already gone and counts as success.
 */
export async function stripeDelete(fetchImpl: typeof fetch, secretKey: string, path: string): Promise<void> {
  const res = await fetchImpl(`https://api.stripe.com${path}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${secretKey}` },
  });
  if (res.status === 404) return;
  if (!res.ok) throw new StripeError(res.status);
}
