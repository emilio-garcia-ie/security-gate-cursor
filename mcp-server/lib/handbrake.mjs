/**
 * Production safety handbrake: merge workspace .env* with process.env and detect production-like signals.
 * Extracted for reuse by MCP `handbrake_scan`, export scripts, and benchmarks.
 */
import { canonicalRoot } from "../../packages/core/src/paths.mjs";
import { readConfinedFile } from "../../packages/core/src/storage.mjs";
import { readProjectPolicy } from "../../packages/core/src/authorization.mjs";

export const BLOCK_MESSAGE =
  "Production environment detected. Live exploit testing has been disabled to protect your data. Only static analysis (Tier 1) is available.";

const DEV_DB_HOST_ALLOWLIST = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "host.docker.internal",
  "mysql",
  "postgres",
  "mongo",
  "mariadb",
  "db",
  "redis"
]);

export function parseDotEnv(text) {
  const out = Object.create(null);
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim().replace(/^export\s+/, "");
    if (!t || t.startsWith("#")) continue;
    const eq = t.indexOf("=");
    if (eq === -1) throw new Error("Unsupported or malformed environment declaration.");
    const key = t.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || ["__proto__", "constructor", "prototype"].includes(key)) throw new Error("Invalid environment key.");
    let val = t.slice(eq + 1).trim();
    if (/\$\(|`/.test(val)) throw new Error("Executable environment expressions are not supported.");
    if (val.startsWith('"') || val.startsWith("'")) {
      const quote = val[0], end = val.lastIndexOf(quote);
      if (end === 0 || (val.slice(end + 1).trim() && !val.slice(end + 1).trim().startsWith("#"))) throw new Error("Unterminated environment value.");
      val = val.slice(1, end);
    } else val = val.replace(/\s+#.*$/, "").trim();
    out[key] = val;
  }
  return out;
}

export async function loadWorkspaceEnvFiles(root) {
  const names = [".env", ".env.local", ".env.production", ".env.production.local", ".env.development.local"];
  const merged = Object.create(null);
  for (const n of names) {
    const bytes = await readConfinedFile(root, n, { optional: true, maxBytes: 100000 });
    const txt = bytes ? new TextDecoder("utf-8", { fatal: true }).decode(bytes) : "";
    if (!txt) continue;
    Object.assign(merged, parseDotEnv(txt));
  }
  return merged;
}

export function mergeEnv(fileEnv) {
  return { ...fileEnv, ...process.env };
}

function normalizeHost(host) {
  if (!host) return "";
  return host.toLowerCase().replace(/^\[|\]$/g, "");
}

function tryParseDbHost(databaseUrl) {
  if (!databaseUrl) return { host: "", dbName: "" };
  const u = databaseUrl.trim();
  try {
    const url = new URL(u.replace(/^jdbc:/, ""));
    return {
      host: normalizeHost(url.hostname),
      dbName: (url.pathname || "").replace(/^\//, "").split("/")[0] || ""
    };
  } catch {
    const mHost = u.match(/@([^/:?]+)(?::\d+)?(?:\/|$|\?)/);
    const mDb = u.match(/\/([^/?]+)(?:\?|$)/);
    return {
      host: normalizeHost(mHost?.[1] || ""),
      dbName: mDb?.[1] || ""
    };
  }
}

function looksLikeProdDbName(name) {
  if (!name) return false;
  const n = name.toLowerCase();
  if (/prod(uction)?/.test(n)) return true;
  if (/(^|[-_])live($|[-_])/.test(n)) return true;
  if (/main[-_]?db/.test(n)) return true;
  return false;
}

/**
 * @param {Record<string, unknown>} env
 * @param {{ policyAllowsDynamic?: boolean }} [options]
 */
export function productionHandbrake(env, { policyAllowsDynamic = false } = {}) {
  const reasons = [];
  const e = (k) => (env[k] ?? "").toString().trim();

  if (/^production$/i.test(e("NODE_ENV"))) reasons.push("NODE_ENV is production");
  if (/^prod(uction)?$/i.test(e("ENV"))) reasons.push("ENV indicates production");
  if (/^production$/i.test(e("RAILS_ENV"))) reasons.push("RAILS_ENV is production");
  if (/^true$/i.test(e("PRODUCTION"))) reasons.push("PRODUCTION is true");

  const dbUrl = e("DATABASE_URL") || e("DB_URL") || e("MYSQL_URL") || e("POSTGRES_URL");
  if (dbUrl) {
    const { host, dbName } = tryParseDbHost(dbUrl);
    if (host && !DEV_DB_HOST_ALLOWLIST.has(host)) {
      reasons.push("Database host is not in the local/dev allowlist (value redacted)");
    }
    if (looksLikeProdDbName(dbName)) {
      reasons.push("Database name looks production-like (value redacted)");
    }
  }

  // Absence of a production signal is never enough on its own. The project must
  // also opt in through its policy file. Even then this answer means "not blocked":
  // each run still needs its own short-lived authorization receipt.
  const dynamicAllowed = reasons.length === 0 && policyAllowsDynamic === true;
  return {
    dynamic_allowed: dynamicAllowed,
    tier1_static_allowed: true,
    user_message: reasons.length ? BLOCK_MESSAGE
      : dynamicAllowed ? "No production signals found and the project policy allows dynamic work. Each run still needs its own short-lived authorization receipt."
        : "Dynamic actions require explicit project policy and a short-lived local authorization receipt.",
    reasons,
    scanned_keys: [
      "NODE_ENV",
      "ENV",
      "RAILS_ENV",
      "PRODUCTION",
      "DATABASE_URL",
      "DB_URL",
      "MYSQL_URL",
      "POSTGRES_URL"
    ]
  };
}

/**
 * @param {string} workspaceRoot Absolute or resolved workspace path
 * @returns {Promise<object>} Same shape as MCP `handbrake_scan` JSON body
 */
export async function runHandbrakeScan(workspaceRoot) {
  const root = await canonicalRoot(workspaceRoot);
  const fileEnv = await loadWorkspaceEnvFiles(root);
  const merged = mergeEnv(fileEnv);
  let policyAllowsDynamic = false;
  try { policyAllowsDynamic = (await readProjectPolicy(root)).policy.advanced_actions.dynamic === true; }
  catch { /* A missing or invalid policy grants nothing. */ }
  const result = productionHandbrake(merged, { policyAllowsDynamic });
  return { workspaceRoot: ".", ...result };
}
