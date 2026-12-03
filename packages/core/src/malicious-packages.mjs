import crypto from "node:crypto";
import { runCommand, parseCommandJson, redact } from "./execution.mjs";
import { canonicalRoot, createPrivateTempDir, removePrivateTempDir } from "./paths.mjs";
import { createResult } from "./results.mjs";
import { newRunId, storeRun } from "./runs.mjs";
import { isObject, queryOsvNpm, readNpmPackageLock, requestJson } from "./intelligence.mjs";

/**
 * Three independent signals about npm dependencies, strongest first:
 *  1. known malware   - OSV "MAL-" records (OpenSSF malicious-packages), a finding;
 *  2. recent release  - a version published in the last few days, a signal to review, never a finding;
 *  3. suspicious code - GuardDog heuristics on direct dependencies, opt-in, a finding that needs review.
 * None of them proves a package is safe.
 */

/** The one GuardDog release this build may run. The user installs it; the version is checked before every scan. */
export const GUARDDOG_PIN = Object.freeze({ package: "guarddog", version: "3.2.0", license: "Apache-2.0" });
export const RELEASE_DATE_ENDPOINT = "https://api.deps.dev/v3/systems/npm/packages/";
const MALWARE_ID = /^MAL-\d{4}-\d+$/;
const GUARDDOG_LABELS = new Set(["no_risks_detected", "low", "suspicious", "high_risk"]);
const DAY_MS = 86_400_000;
const safeText = (value) => redact(String(value)).replace(/[\u0000-\u001f]/g, " ").slice(0, 500);

function finding(kind, item, id, severity, message, extra = {}) {
  return { fingerprint: crypto.createHash("sha256").update(JSON.stringify([kind, item.name, item.version, id])).digest("hex"),
    kind, rule_id: safeText(id), package: item.name, version: item.version, severity, message: safeText(message),
    path: "package-lock.json", line: 1, source: kind === "suspicious_code" ? "guarddog" : "osv", ...extra };
}

/** Split OSV rows into live malware findings and withdrawn reports. A withdrawn report is never a finding. */
export function knownMalware(rows) {
  const findings = [], withdrawn = [];
  for (const row of rows) for (const record of row.vulns || []) {
    if (!MALWARE_ID.test(record?.id || "")) continue;
    if (typeof record.withdrawn === "string" && record.withdrawn) { withdrawn.push({ id: record.id, package: row.name, version: row.version, withdrawn: record.withdrawn }); continue; }
    findings.push(finding("known_malware", row, record.id, "CRITICAL",
      record.identity_incomplete ? "Reported as malicious; the full record could not be read, so a withdrawal cannot be ruled out." : (typeof record.summary === "string" && record.summary ? record.summary : "Reported as a malicious package."),
      { reference: "https://osv.dev/vulnerability/" + record.id }));
  }
  return { findings, withdrawn };
}

/**
 * Look up when each exact version was published. A version the service does not know (for example a private
 * package) is reported as unknown; a failed request is an error and makes the check incomplete.
 * @param {any} options
 */
export async function releaseAges({ packages, minAgeDays = 7, fetchImpl = globalThis.fetch, endpoint = RELEASE_DATE_ENDPOINT, now = Date.now(), concurrency = 8, timeoutMs = 10_000, deadlineMs = 60_000, signal } = {}) {
  const recent = [], unknown = [], failed = [];
  const deadline = Date.now() + deadlineMs;
  let next = 0;
  const worker = async () => {
    while (next < packages.length) {
      const item = packages[next++];
      if (Date.now() >= deadline || signal?.aborted) { failed.push(item); continue; }
      let json;
      try {
        json = await requestJson(endpoint + encodeURIComponent(item.name) + "/versions/" + encodeURIComponent(item.version),
          { fetchImpl, timeoutMs: Math.max(1, Math.min(timeoutMs, deadline - Date.now())), maxBytes: 1_000_000, signal, headers: { "user-agent": "security-gate/0.4" } });
      } catch (error) {
        if (/^HTTP 404$/.test(error?.message || "")) unknown.push({ name: item.name, version: item.version }); else failed.push(item);
        continue;
      }
      const published = Date.parse(json?.publishedAt);
      if (!isObject(json) || json.versionKey?.name !== item.name || json.versionKey?.version !== item.version) { failed.push(item); continue; }
      if (!Number.isFinite(published)) { unknown.push({ name: item.name, version: item.version }); continue; }
      const ageDays = Math.floor((now - published) / DAY_MS);
      if (ageDays < minAgeDays) recent.push({ name: item.name, version: item.version, published_at: new Date(published).toISOString(), age_days: Math.max(0, ageDays), direct: item.direct === true });
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, packages.length) }, worker));
  const order = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  return { recent: recent.sort(order), unknown: unknown.sort(order), failed: failed.length };
}

/** Parse one GuardDog JSON report. Throws when it is not about the requested package or reports its own errors. */
export function parseGuarddogReport(value, item) {
  if (!isObject(value) || value.package !== item.name || value.package_version !== item.version || !isObject(value.risk_score) ||
    !GUARDDOG_LABELS.has(value.risk_score.label) || !Array.isArray(value.risks) || !isObject(value.results) ||
    !isObject(value.errors) || Object.keys(value.errors).length) throw new Error("Invalid or incomplete GuardDog report.");
  const rules = Object.entries(value.results).filter(([, hit]) => hit !== null && !(isObject(hit) && !Object.keys(hit).length) && !(Array.isArray(hit) && !hit.length) && hit !== "")
    .map(([rule]) => safeText(rule).slice(0, 100)).sort().slice(0, 20);
  return { label: value.risk_score.label, score: Number.isFinite(value.risk_score.score) ? value.risk_score.score : null, rules };
}

/**
 * Opt-in GuardDog scan of direct dependencies. GuardDog downloads each package from the npm registry and reads its
 * code inside its own sandbox; the package is never installed or run, and the scan cannot see the project.
 * @param {any} options
 */
export async function scanWithGuarddog({ packages, command = "guarddog", runner = runCommand, maxPackages = 25, perPackageMs = 120_000, deadlineMs = 150_000, signal } = {}) {
  const outcome = { version: GUARDDOG_PIN.version, requested: packages.length, scanned: 0, findings: [], low: [], errors: [] };
  if (!packages.length) return outcome;
  const temporary = await createPrivateTempDir("security-gate-guarddog-");
  // A private HOME and TMPDIR keep GuardDog's cache and downloads out of the project and the user's home.
  const env = { HOME: temporary, TMPDIR: temporary, ...(typeof process.env.PATH === "string" ? { PATH: process.env.PATH } : {}) };
  try {
    let version = null;
    try {
      const probe = await runner({ command, args: ["--version"], cwd: temporary, env, timeoutMs: 30_000, maxOutputBytes: 4096, signal });
      if (probe.exitCode === 0) version = String(probe.stdout ?? "").trim().split(/\s+/).pop() || null;
    } catch { /* Reported below. */ }
    if (version !== GUARDDOG_PIN.version) {
      outcome.errors.push({ code: "guarddog_unavailable", message: `GuardDog ${GUARDDOG_PIN.version} was not found. Install that exact version yourself, for example: uv tool install guarddog==${GUARDDOG_PIN.version}` });
      return outcome;
    }
    const deadline = Date.now() + deadlineMs;
    const selected = packages.slice(0, maxPackages);
    if (packages.length > selected.length) outcome.errors.push({ code: "guarddog_limit", message: `Only the first ${maxPackages} direct dependencies were scanned.` });
    for (const item of selected) {
      if (Date.now() >= deadline || signal?.aborted) { outcome.errors.push({ code: "guarddog_incomplete", message: "The GuardDog time limit was reached before every direct dependency was scanned." }); break; }
      try {
        // Names come from the validated lockfile; a leading dash could still be read as an option.
        if (item.name.startsWith("-")) throw new Error("Unsafe package name.");
        const execution = await runner({ command, args: ["npm", "scan", item.name, "--version", item.version, "--output-format", "json"], cwd: temporary, env,
          timeoutMs: Math.max(1, Math.min(perPackageMs, deadline - Date.now())), maxOutputBytes: 4_000_000, signal });
        if (execution.timedOut || execution.cancelled || execution.overflowed || execution.exitCode !== 0) throw new Error("GuardDog did not complete.");
        const report = parseGuarddogReport(parseCommandJson(execution), item);
        outcome.scanned++;
        if (report.label === "low") outcome.low.push({ name: item.name, version: item.version, rules: report.rules });
        if (report.label === "suspicious" || report.label === "high_risk") {
          outcome.findings.push(finding("suspicious_code", item, "guarddog:" + report.label, report.label === "high_risk" ? "ERROR" : "WARNING",
            `GuardDog rated this package ${report.label.replace("_", " ")}. This is a heuristic result that needs review, not proof of malware.`, { score: report.score, rules: report.rules }));
        }
      } catch {
        outcome.errors.push({ code: "guarddog_incomplete", package: item.name, message: "GuardDog could not scan this package or returned an incomplete report." });
      }
    }
    return outcome;
  } finally { await removePrivateTempDir(temporary); }
}

/**
 * Check npm dependencies for malicious-package signals. Nothing is sent without network consent.
 * @param {any} options
 */
export async function checkMaliciousPackages({ workspaceRoot, networkAllowed = false, minAgeDays = 7, guarddog = false, fetchImpl = globalThis.fetch, runner = runCommand, commands = { guarddog: "guarddog" }, now = Date.now(), maxPackages = 2000, signal } = {}) {
  if (!Number.isSafeInteger(minAgeDays) || minAgeDays < 1 || minAgeDays > 90) throw new Error("minAgeDays must be between 1 and 90.");
  const root = await canonicalRoot(workspaceRoot);
  const runId = newRunId();
  const scope = { kind: "malicious_packages", ecosystem: "npm", lock_path: "package-lock.json" };
  const provenance = { sources: [], network_authorized: networkAllowed === true, network_destinations: [], min_age_days: minAgeDays, reachability: "not_assessed" };
  const signals = { recent_releases: [], unknown_release_date: [], withdrawn_reports: [], guarddog_low: [] };
  const done = (result) => Object.assign(result, { signals });
  const lock = await readNpmPackageLock(root);
  if (lock.state === "blocked" || !lock.packages.length) {
    return done(createResult({ runId, state: "not_run", scope, provenance, limitations: [lock.state === "blocked" ? "No supported npm lockfile was found (package-lock.json v2 or v3). Nothing was checked." : "The lockfile lists no registry packages. Nothing was checked."] }));
  }
  const requested = lock.packages.length + lock.skipped.length;
  if (networkAllowed !== true) {
    return done(createResult({ runId, state: "blocked", scope, provenance, coverage: { requested, skipped: requested },
      limitations: ["This check sends package names and versions to api.osv.dev and api.deps.dev" + (guarddog ? ", and GuardDog downloads packages from registry.npmjs.org" : "") + ". Allow network access to consent."] }));
  }
  const errors = [], limitations = [];
  const packages = lock.packages.slice(0, maxPackages);
  if (lock.skipped.length || packages.length < lock.packages.length) errors.push({ code: "packages_omitted", message: "Some lockfile entries are unsupported or exceed the package limit and were not checked." });

  provenance.sources.push("osv_malicious_packages");
  provenance.network_destinations.push("api.osv.dev");
  const osv = await queryOsvNpm({ packages, networkAllowed: true, fetchImpl, signal });
  const malware = knownMalware(osv.rows);
  signals.withdrawn_reports = malware.withdrawn;
  const findings = [...malware.findings];
  const osvFailed = osv.rows.filter((row) => row.errors.length).length;
  if (osvFailed) errors.push({ code: "osv_incomplete", message: `${osvFailed} package lookup(s) failed or returned invalid evidence.` });

  provenance.sources.push("release_age");
  provenance.network_destinations.push("api.deps.dev");
  const ages = await releaseAges({ packages, minAgeDays, fetchImpl, now, signal });
  signals.recent_releases = ages.recent;
  signals.unknown_release_date = ages.unknown;
  if (ages.failed) errors.push({ code: "release_age_incomplete", message: `The release date of ${ages.failed} package(s) could not be looked up.` });
  if (ages.recent.length) limitations.push(`${ages.recent.length} dependency version(s) were published less than ${minAgeDays} days ago. Most malicious releases are found within days; review them before trusting.`);
  if (ages.unknown.length) limitations.push(`${ages.unknown.length} dependency version(s) have no public release date (for example private packages).`);
  if (malware.withdrawn.length) limitations.push(`${malware.withdrawn.length} malware report(s) were withdrawn by their source and are not counted as findings.`);

  if (guarddog === true) {
    const direct = packages.filter((item) => item.direct === true);
    provenance.sources.push("guarddog");
    provenance.network_destinations.push("registry.npmjs.org");
    const scan = await scanWithGuarddog({ packages: direct, command: commands.guarddog, runner, signal });
    provenance.guarddog = { version: scan.version, direct_dependencies: scan.requested, scanned: scan.scanned };
    signals.guarddog_low = scan.low;
    errors.push(...scan.errors);
    const reported = new Set(malware.findings.map((item) => item.package + "@" + item.version));
    for (const item of scan.findings) findings.push({ ...item, corroborated: reported.has(item.package + "@" + item.version) });
    limitations.push("GuardDog scanned direct dependencies only. Its results are heuristic and need review.");
  }
  limitations.push("Known-malware detection only covers packages already reported to OSV. A clean result does not show a package is safe.");
  const scanned = errors.length ? Math.max(0, packages.length - osvFailed - ages.failed) : requested;
  const state = signal?.aborted ? "cancelled" : errors.length ? "partial" : "completed";
  return done(createResult({ runId, state, scope, provenance, findings, errors, limitations,
    coverage: state === "completed" ? { requested, scanned: requested } : { requested, scanned: Math.min(scanned, requested), skipped: requested - Math.min(scanned, requested), errors: errors.length } }));
}

/**
 * Run the check beside a code check and return it as a separate, stored result with its own state and verdict.
 * @param {any} options
 */
export async function checkMaliciousPackagesForCheck(options = {}) {
  let result;
  try { result = await checkMaliciousPackages(options); }
  catch {
    result = Object.assign(createResult({ runId: newRunId(), state: "failed", scope: { kind: "malicious_packages" }, provenance: { network_authorized: options.networkAllowed === true, network_destinations: [] },
      errors: [{ code: "malicious_package_check_unavailable", message: "The malicious-package check could not be prepared for this workspace." }] }), { signals: {} });
  }
  let stored = true;
  try { await storeRun(options.workspaceRoot, result); } catch { stored = false; }
  return { run_id: result.run_id, stored, state: result.state, verdict: result.verdict, coverage: result.coverage, findings: result.findings, signals: result.signals,
    errors: result.errors, limitations: result.limitations, sources: result.provenance.sources ?? [], guarddog: result.provenance.guarddog,
    network_authorized: result.provenance.network_authorized === true, network_destinations: result.provenance.network_destinations ?? [] };
}
