#!/usr/bin/env node
// Public-repo hygiene gate (complements gitleaks in CI):
//  - no absolute local home paths (macOS or Linux home directories)
//  - no hardcoded Cloudflare account_id in wrangler config
//  - no live Stripe / Resend / GitHub / private-key material
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";

const files = execSync("git ls-files -co --exclude-standard", { encoding: "utf8" })
  .split("\n")
  .filter((f) => f && !f.startsWith("node_modules/") && f !== "pnpm-lock.yaml" && f !== "scripts/scan-public-hygiene.mjs");

const rules = [
  { name: "absolute macOS home path", test: (s) => s.includes("/" + "Users/") },
  { name: "absolute Linux home path", test: (s) => /\/home\/[a-z][a-z0-9_-]{1,31}\//.test(s) },
  { name: "Stripe live secret", test: (s) => /\b(sk|rk)_live_[0-9A-Za-z]{8,}/.test(s) },
  { name: "Stripe webhook secret", test: (s) => /\bwhsec_[0-9A-Za-z]{20,}/.test(s) },
  { name: "Resend API key", test: (s) => /\bre_[0-9A-Za-z]{8,}_[0-9A-Za-z]{8,}/.test(s) },
  { name: "GitHub token", test: (s) => /\bgh[pousr]_[0-9A-Za-z]{30,}/.test(s) },
  { name: "PEM private key", test: (s) => s.includes("-----BEGIN " + "PRIVATE KEY") || s.includes("-----BEGIN " + "OPENSSH") },
  { name: "Ed25519 private seed in JSON", test: (s) => /"private_key_b64url"\s*:\s*"[A-Za-z0-9_-]{43}"/.test(s) },
];

let failed = false;
for (const f of files) {
  let text;
  try {
    text = readFileSync(f, "utf8");
  } catch {
    continue;
  }
  for (const r of rules) {
    if (r.test(text)) {
      console.error(`✗ ${f}: ${r.name}`);
      failed = true;
    }
  }
  if (f.startsWith("wrangler.") && /"account_id"\s*:/.test(text)) {
    console.error(`✗ ${f}: hardcoded account_id`);
    failed = true;
  }
}
if (failed) process.exit(1);
console.log(`✓ hygiene scan passed (${files.length} files)`);
