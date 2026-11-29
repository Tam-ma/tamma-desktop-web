#!/usr/bin/env node
// Generate an Ed25519 seat-signing key for SEAT_SIGNING_KEYS_JSON.
//
//   node scripts/gen-seat-key.mjs [kid]            → new keyring JSON (single active key)
//   node scripts/gen-seat-key.mjs [kid] --rotate   → just the new key entry, to prepend
//
// Prints to stdout only. Pipe straight into `wrangler secret put` — never
// commit the output:
//   node scripts/gen-seat-key.mjs seat-2026-11 | pnpm wrangler secret put SEAT_SIGNING_KEYS_JSON
const args = process.argv.slice(2);
const rotate = args.includes("--rotate");
const kid = args.find((a) => !a.startsWith("--")) ?? `seat-${new Date().toISOString().slice(0, 7)}`;

let valid = kid.length > 0 && kid.length <= 128;
for (const ch of kid) {
  const c = ch.charCodeAt(0);
  const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || "-_.:".includes(ch);
  if (!ok) valid = false;
}
if (!valid) {
  console.error("kid must match tamma-brain is_valid_id: [A-Za-z0-9._:-]{1,128}");
  process.exit(1);
}

const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
const entry = { kid, public_key_b64url: jwk.x, private_key_b64url: jwk.d };

if (rotate) {
  process.stdout.write(`${JSON.stringify(entry)}\n`);
} else {
  process.stdout.write(`${JSON.stringify({ active_kid: kid, keys: [entry] })}\n`);
}
console.error(`\nPublic key for tamma-brain: TAMMA_BRAIN_SEAT_PUBKEYS=${kid}:${jwk.x}`);
