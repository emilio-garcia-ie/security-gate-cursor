import { readConfinedFile } from "./storage.mjs";
export { writeJsonAtomically } from "./storage.mjs";

export const OSV_BATCH_ENDPOINT = "https://api.osv.dev/v1/querybatch";
export const KEV_ENDPOINT = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value) => typeof value === "string" && value.length > 0;
const validTime = (value) => text(value) && Number.isFinite(Date.parse(value));
const namePattern = /^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i;
const versionPattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const validIdentity = (item) => isObject(item) && namePattern.test(item.name || "") && versionPattern.test(item.version || "");
/** OSV ecosystems this build may query, each with the exact package identity it accepts. Keys are OSV's own names. */
export const OSV_ECOSYSTEMS = Object.freeze({
  npm: { name: namePattern, version: versionPattern },
  // PyPI names are sent in normalised form (PEP 503); versions are exact pins, never ranges or wildcards.
  PyPI: { name: /^[a-z0-9]+(?:-[a-z0-9]+)*$/, version: /^[A-Za-z0-9][A-Za-z0-9.!+_-]*$/ },
  "crates.io": { name: /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/, version: versionPattern }
});
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;

export function parseNpmPackageLock(lock) {
  if (!isObject(lock) || ![2, 3].includes(lock.lockfileVersion) || !isObject(lock.packages) || !isObject(lock.packages[""])) return { state: "blocked", packages: [], skipped: [], error: "A package-lock v2/v3 with a root package record is required." };
  const records = Object.entries(lock.packages);
  if (records.length > 20000) return { state: "blocked", packages: [], skipped: [], error: "Lockfile exceeds package limit." };
  const directPaths = new Set();
  for (const [location, entry] of records.filter(([location]) => !location.includes("node_modules/"))) {
    if (!isObject(entry)) continue;
    for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
      if (entry[field] !== undefined && !isObject(entry[field])) return { state: "blocked", packages: [], skipped: [], error: "Malformed lockfile dependency declarations." };
      for (const name of Object.keys(entry[field] || {})) {
        let parent = location;
        while (true) {
          const candidate = (parent ? parent + "/" : "") + "node_modules/" + name;
          if (lock.packages[candidate]) { directPaths.add(candidate); break; }
          if (!parent) break;
          parent = parent.includes("/") ? parent.slice(0, parent.lastIndexOf("/")) : "";
        }
      }
    }
  }
  const packages = [], skipped = [], local = [];
  // Declared npm workspaces: member folders and the links to them are the project's own code, not registry packages.
  const memberPath = (value) => typeof value === "string" && /^[A-Za-z0-9@._-]+(\/[A-Za-z0-9@._-]+)*$/.test(value) && !value.split("/").some((part) => part === ".." || part === "." || part === "node_modules");
  // Only folders the root declares as workspaces qualify; any other local link (for example file:) stays unsupported.
  const declared = Array.isArray(lock.packages[""].workspaces) ? lock.packages[""].workspaces.filter((pattern) => typeof pattern === "string") : [];
  const isDeclared = (location) => declared.some((pattern) => pattern === location ||
    (pattern.endsWith("/*") && memberPath(pattern.slice(0, -2)) && location.startsWith(pattern.slice(0, -1)) && !location.slice(pattern.length - 1).includes("/")));
  const members = new Set(records.filter(([location, entry]) => memberPath(location) && isDeclared(location) && isObject(entry) && !entry.link && entry.resolved === undefined).map(([location]) => location));
  for (const [location, entry] of records) {
    if (!location) continue;
    if (members.has(location) || (isObject(entry) && entry.link === true && location.startsWith("node_modules/") && members.has(entry.resolved))) { local.push({ path: location }); continue; }
    const slotName = location.slice(location.lastIndexOf("node_modules/") + 13);
    const name = entry?.name ?? slotName;
    if (!isObject(entry) || !location.includes("node_modules/") || location.split("/").some((part) => part === ".." || part === "." || !part) || location.includes("\\") || entry.link || !validIdentity({ name, version: entry.version }) || (entry.resolved !== undefined && (typeof entry.resolved !== "string" || !entry.resolved.startsWith("https://")))) {
      skipped.push({ path: location, reason: "unsupported_or_inexact_package" }); continue;
    }
    packages.push({ name, version: entry.version, direct: directPaths.has(location), path: location, dev: entry.dev === true, optional: entry.optional === true });
  }
  for (const name of Object.keys({ ...lock.packages[""].dependencies, ...lock.packages[""].devDependencies, ...lock.packages[""].optionalDependencies })) {
    if (!Object.hasOwn(lock.packages, "node_modules/" + name)) skipped.push({ path: "node_modules/" + name, reason: "declared_package_missing_from_lock" });
  }
  packages.sort((a, b) => compare(a.name, b.name) || compare(a.version, b.version) || compare(a.path, b.path));
  return { state: skipped.length ? "partial" : packages.length ? "completed" : "not_run", packages, skipped, local };
}

export async function readNpmPackageLock(root) {
  try { return { ...parseNpmPackageLock(JSON.parse((await readConfinedFile(root, "package-lock.json")).toString("utf8"))), lockPath: "package-lock.json" }; }
  catch { return { state: "blocked", packages: [], skipped: [], lockPath: "package-lock.json", error: "package-lock.json is missing, unreadable, unsafe or malformed." }; }
}

/** Bound the entire response, including body reading. Redirects cannot broaden consent. */
/** @param {string} url @param {any} options */
export async function requestJson(url, { fetchImpl = globalThis.fetch, timeoutMs = 10000, maxBytes = 8_000_000, signal, ...options } = {}) {
  const controller = new AbortController();
  let timer, reader;
  const abort = () => controller.abort();
  const aborted = new Promise((_, reject) => {
    controller.signal.addEventListener("abort", () => reject(new Error("Request cancelled or timed out.")), { once: true });
    timer = setTimeout(abort, timeoutMs);
  });
  if (signal?.aborted) abort(); else signal?.addEventListener("abort", abort, { once: true });
  try {
    return await Promise.race([aborted, (async () => {
      const response = await fetchImpl(url, { ...options, redirect: "error", signal: controller.signal });
      if (!response?.ok) throw new Error("HTTP " + (response?.status ?? "unknown"));
      if (response.body?.getReader) {
        reader = response.body.getReader();
        const chunks = []; let length = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          length += value.byteLength;
          if (length > maxBytes) throw new Error("Response exceeds byte limit.");
          chunks.push(Buffer.from(value));
        }
        return JSON.parse(Buffer.concat(chunks).toString("utf8"));
      }
      // Injected unit-test responses may expose json() without a streaming body.
      const json = await response.json();
      if (Buffer.byteLength(JSON.stringify(json)) > maxBytes) throw new Error("Response exceeds byte limit.");
      return json;
    })()]);
  } finally {
    clearTimeout(timer); signal?.removeEventListener("abort", abort);
    controller.abort();
    if (reader) void reader.cancel().catch(() => {});
  }
}

function summaryValid(value) { return isObject(value) && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(value.id || "") && validTime(value.modified); }
function recordValid(value, id) {
  return summaryValid(value) && value.id === id && (value.schema_version === undefined || /^1\.\d+\.\d+$/.test(value.schema_version)) && ["aliases", "related"].every((key) => value[key] === undefined || (Array.isArray(value[key]) && value[key].every(text)));
}

/** Query OSV for exact npm identities. @param {any} options */
export const queryOsvNpm = (options = {}) => queryOsv({ ...options, ecosystem: "npm" });

/** Query OSV for exact package identities in one supported ecosystem (`npm`, `PyPI` or `crates.io`). @param {any} options */
export async function queryOsv({ ecosystem = "npm", packages, networkAllowed = false, fetchImpl = globalThis.fetch, endpoint = OSV_BATCH_ENDPOINT, timeoutMs = 10000, batchSize = 100, maxPages = 10, maxRequests = 1000, maxResponseBytes = 8_000_000, signal } = {}) {
  for (const [value, maximum] of [[batchSize, 1000], [timeoutMs, 30000], [maxPages, 100], [maxRequests, 1000], [maxResponseBytes, 16_000_000]]) if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new Error("Invalid OSV resource limit.");
  const identity = Object.hasOwn(OSV_ECOSYSTEMS, ecosystem) ? OSV_ECOSYSTEMS[ecosystem] : null;
  if (!identity) throw new Error("Unsupported OSV ecosystem.");
  if (!Array.isArray(packages) || packages.length > 5000 || !packages.every((item) => isObject(item) && identity.name.test(item.name || "") && identity.version.test(item.version || ""))) throw new Error(`OSV requires bounded exact ${ecosystem} identities.`);
  const coverage = { requested: packages.length, scanned: 0, skipped: packages.length, errors: 0 };
  if (!packages.length) return { state: "not_run", coverage, rows: [] };
  if (networkAllowed !== true) return { state: "blocked", coverage, rows: [], error: "OSV queries require explicit network consent." };
  const rows = packages.map((item) => ({ ...item, vulns: [], errors: [], reachability: "not_assessed" }));
  const details = new Map();
  let requests = 0;
  const deadline = Date.now() + 90000;
  const request = async (url, options = {}) => {
    if (++requests > maxRequests || Date.now() >= deadline || signal?.aborted) throw new Error("OSV request budget exhausted or cancelled.");
    return requestJson(url, { ...options, fetchImpl, timeoutMs: Math.min(timeoutMs, deadline - Date.now()), maxBytes: maxResponseBytes, signal });
  };
  for (let offset = 0; offset < rows.length; offset += batchSize) {
    let pending = rows.slice(offset, offset + batchSize).map((row) => ({ row, token: undefined, seen: new Set(), pages: 0 }));
    while (pending.length) {
      let json;
      try {
        json = await request(endpoint, { method: "POST", headers: { "content-type": "application/json", "user-agent": "security-gate/0.4" }, body: JSON.stringify({ queries: pending.map(({ row, token }) => ({ package: { ecosystem, name: row.name }, version: row.version, ...(token ? { page_token: token } : {}) })) }) });
        if (!isObject(json) || json.error || !Array.isArray(json.results) || json.results.length !== pending.length) throw new Error("Malformed or incomplete OSV batch response.");
      } catch {
        for (const { row } of pending) row.errors.push("OSV batch request failed or returned invalid evidence.");
        break;
      }
      const next = [];
      for (let i = 0; i < pending.length; i++) {
        const item = pending[i], value = json.results[i], row = item.row;
        if (!isObject(value) || Object.keys(value).some((key) => !["vulns", "next_page_token"].includes(key)) || (Object.hasOwn(value, "vulns") && !Array.isArray(value.vulns)) || (value.next_page_token !== undefined && typeof value.next_page_token !== "string")) {
          row.errors.push("Malformed OSV package result."); continue;
        }
        for (const summary of value.vulns || []) {
          if (!summaryValid(summary)) { row.errors.push("Malformed OSV vulnerability summary."); continue; }
          if (row.vulns.some((existing) => existing.id === summary.id)) continue;
          if (!details.has(summary.id)) {
            try {
              const record = await request(new URL(endpoint).origin + "/v1/vulns/" + encodeURIComponent(summary.id));
              if (!recordValid(record, summary.id)) throw new Error("Invalid OSV record.");
              details.set(summary.id, record);
            } catch { details.set(summary.id, null); }
          }
          const record = details.get(summary.id);
          row.vulns.push(record || { id: summary.id, modified: summary.modified, identity_incomplete: true });
          if (!record) row.errors.push("Full record unavailable for " + summary.id + ".");
        }
        if (value.next_page_token) {
          item.pages++;
          if (item.pages >= maxPages || item.seen.has(value.next_page_token)) row.errors.push("OSV pagination limit or repeated token.");
          else { item.seen.add(value.next_page_token); item.token = value.next_page_token; next.push(item); }
        }
      }
      pending = next;
    }
  }
  for (const row of rows) {
    row.queried_at = new Date().toISOString();
    if (row.errors.length) { row.error = row.errors.join(" "); coverage.errors++; }
    else { coverage.scanned++; coverage.skipped--; }
  }
  return { state: signal?.aborted ? "cancelled" : coverage.errors ? "partial" : "completed", coverage, rows, endpoint, requests };
}

export function extractOsvCves(vulnerabilities) {
  const result = new Set();
  for (const vulnerability of vulnerabilities || []) for (const value of [vulnerability?.id, ...(Array.isArray(vulnerability?.aliases) ? vulnerability.aliases : [])]) if (typeof value === "string" && /^CVE-\d{4}-\d+$/i.test(value.trim())) result.add(value.trim().toUpperCase());
  return [...result].sort();
}

export function validateKev(value) {
  if (!isObject(value) || !text(value.catalogVersion) || !validTime(value.dateReleased) || !Array.isArray(value.vulnerabilities) || !Number.isSafeInteger(value.count) || value.count !== value.vulnerabilities.length || !value.vulnerabilities.every((row) => isObject(row) && /^CVE-\d{4}-\d+$/.test(row.cveID))) throw new Error("Malformed KEV catalog.");
  return value;
}
