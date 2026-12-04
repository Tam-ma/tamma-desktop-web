import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { parse, printParseErrorCode } from "jsonc-parser";

const productionName = "tamma-desktop-web";
const productionHost = "desktop.tamma.dev";
const qaSuffix = ".qa.tamma.dev";
const oidcVars = [
  "OIDC_ISSUER",
  "OIDC_CLIENT_ID",
  "OIDC_DISPLAY_NAME",
  "OIDC_THEME",
  "OIDC_DESKTOP_CLIENT_ID",
  "OIDC_DESKTOP_LOOPBACK",
  "OIDC_EVENTS_CLIENT_ID",
];

const deployEnv = process.env.DEPLOY_ENV;
if (deployEnv !== "production" && deployEnv !== "qa") {
  throw new Error("DEPLOY_ENV must be production or qa");
}
const qa = deployEnv === "qa";
const workerName = qa ? `${productionName}-qa` : productionName;
const databaseName = workerName;

const customDomain = (process.env.CUSTOM_DOMAIN ?? "").trim().toLowerCase().replace(/\.$/, "");
if (!/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(customDomain)) {
  throw new Error("CUSTOM_DOMAIN must be a bare DNS hostname");
}
const publicOrigin = new URL((process.env.PUBLIC_ORIGIN_VAR ?? "").trim());
if (publicOrigin.protocol !== "https:" || publicOrigin.username || publicOrigin.password ||
    publicOrigin.port || publicOrigin.href !== `${publicOrigin.origin}/`) {
  throw new Error("PUBLIC_ORIGIN must be an HTTPS origin without a port or path");
}
const originHost = publicOrigin.hostname.replace(/\.$/, "");

// Wrangler can override an existing custom domain in non-interactive mode.
// Reserve separate namespaces for both the default and configured hosts.
if (qa && (workerName === productionName || databaseName === productionName ||
    [customDomain, originHost].some((host) => host === productionHost || !host.endsWith(qaSuffix)))) {
  throw new Error("QA requires separate Worker and D1 names and hostnames under qa.tamma.dev");
}
if (!qa && [customDomain, originHost].some((host) => host.endsWith(qaSuffix))) {
  throw new Error("Production cannot use hostnames reserved for QA");
}

const errors = [];
const config = parse(readFileSync("wrangler.jsonc", "utf8"), errors, { allowTrailingComma: true });
if (errors.length > 0) {
  throw new Error(`Invalid wrangler.jsonc: ${errors.map(({ error, offset }) => `${printParseErrorCode(error)} at offset ${offset}`).join(", ")}`);
}
if (!config?.vars || typeof config.vars !== "object" || Array.isArray(config.vars) ||
    !Array.isArray(config.d1_databases) || config.d1_databases.length !== 1 ||
    config.d1_databases[0]?.binding !== "DB") {
  throw new Error("wrangler.jsonc must specify vars and exactly one D1 binding named DB");
}

function findDatabase() {
  const output = execFileSync("pnpm", ["exec", "wrangler", "d1", "list", "--json"], { encoding: "utf8" });
  return JSON.parse(output).find((db) => db.name === databaseName);
}

let database = findDatabase();
if (!database) {
  console.log(`D1 database "${databaseName}" not found; creating it...`);
  execFileSync("pnpm", ["exec", "wrangler", "d1", "create", databaseName], { stdio: "inherit" });
  database = findDatabase();
}
if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(database?.uuid ?? "") ||
    database.uuid === "00000000-0000-0000-0000-000000000000") {
  throw new Error(`Unable to resolve a D1 UUID for ${databaseName}`);
}

config.name = workerName;
config.d1_databases[0].database_name = databaseName;
config.d1_databases[0].database_id = database.uuid;
config.routes = [{ pattern: customDomain, custom_domain: true }];
// Public deployments require real session secrets and disable dev conveniences.
config.vars.ENVIRONMENT = "production";
config.vars.PUBLIC_ORIGIN = `https://${originHost}`;
for (const key of oidcVars) {
  const value = process.env[key]?.trim();
  if (value) config.vars[key] = value;
}

console.log(`Prepared ${deployEnv} deployment for Worker "${workerName}" and D1 "${databaseName}" (${database.uuid})`);
writeFileSync(process.env.DEPLOY_CONFIG, JSON.stringify(config, null, 2) + "\n");
