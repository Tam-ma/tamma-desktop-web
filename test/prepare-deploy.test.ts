import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, expect, it } from "vitest";

const script = fileURLToPath(new URL("../scripts/prepare-deploy.mjs", import.meta.url));
const source = readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8");
const productionUuid = "11111111-1111-4111-8111-111111111111";
const qaUuid = "22222222-2222-4222-8222-222222222222";
let cwd: string;

beforeEach(() => {
  cwd = mkdtempSync(join(tmpdir(), "desktop-web-deploy-"));
  writeFileSync(join(cwd, "wrangler.jsonc"), source);
  writeFileSync(join(cwd, "pnpm"), `#!/bin/sh
echo "$*" >> calls
test "$*" = "exec wrangler d1 list --json" || exit 1
echo '[{"name":"tamma-desktop-web","uuid":"${productionUuid}"},{"name":"tamma-desktop-web-qa","uuid":"${qaUuid}"}]'
`, { mode: 0o700 });
});

afterEach(() => rmSync(cwd, { recursive: true, force: true }));

function prepare(env: Record<string, string> = {}) {
  return spawnSync(process.execPath, [script], {
    cwd,
    encoding: "utf8",
    env: {
      PATH: cwd,
      DEPLOY_ENV: "qa",
      DEPLOY_CONFIG: "deploy.json",
      CUSTOM_DOMAIN: "desktop.qa.tamma.dev",
      PUBLIC_ORIGIN_VAR: "https://desktop.qa.tamma.dev",
      ...env,
    },
  });
}

it("binds QA to its own Worker and D1 and writes OIDC vars to a separate config", () => {
  const result = prepare({ OIDC_CLIENT_ID: "qa-web", OIDC_DISPLAY_NAME: 'QA "sign-in"', OIDC_THEME: " " });
  expect(result.stderr).toBe("");
  expect(result.status).toBe(0);
  const config = JSON.parse(readFileSync(join(cwd, "deploy.json"), "utf8"));
  expect(config).toMatchObject({
    name: "tamma-desktop-web-qa",
    d1_databases: [{ binding: "DB", database_name: "tamma-desktop-web-qa", database_id: qaUuid }],
    routes: [{ pattern: "desktop.qa.tamma.dev", custom_domain: true }],
    vars: {
      ENVIRONMENT: "production",
      PUBLIC_ORIGIN: "https://desktop.qa.tamma.dev",
      OIDC_CLIENT_ID: "qa-web",
      OIDC_DISPLAY_NAME: 'QA "sign-in"',
    },
  });
  expect(config.vars).not.toHaveProperty("OIDC_THEME");
  expect(readFileSync(join(cwd, "wrangler.jsonc"), "utf8")).toBe(source);
});

it("resolves the production Worker and D1", () => {
  const result = prepare({
    DEPLOY_ENV: "production",
    CUSTOM_DOMAIN: "desktop.tamma.dev",
    PUBLIC_ORIGIN_VAR: "https://desktop.tamma.dev",
  });
  expect(result.stderr).toBe("");
  expect(result.status).toBe(0);
  expect(JSON.parse(readFileSync(join(cwd, "deploy.json"), "utf8"))).toMatchObject({
    name: "tamma-desktop-web",
    d1_databases: [{ database_name: "tamma-desktop-web", database_id: productionUuid }],
    routes: [{ pattern: "desktop.tamma.dev", custom_domain: true }],
  });
});

it.each([
  ["DEPLOY_ENV", "staging"],
  ["DEPLOY_ENV", "production"],
  ["CUSTOM_DOMAIN", "DESKTOP.TAMMA.DEV."],
  ["PUBLIC_ORIGIN_VAR", "https://DESKTOP.TAMMA.DEV."],
])("rejects %s=%s before calling Wrangler", (key, value) => {
  expect(prepare({ [key]: value }).status).toBe(1);
  expect(() => readFileSync(join(cwd, "calls"))).toThrow(/ENOENT/);
});

it("rejects malformed JSONC before calling Wrangler", () => {
  writeFileSync(join(cwd, "wrangler.jsonc"), source + "}}");
  const result = prepare();
  expect(result.status).toBe(1);
  expect(result.stderr).toContain("Invalid wrangler.jsonc");
  expect(() => readFileSync(join(cwd, "calls"))).toThrow(/ENOENT/);
});
