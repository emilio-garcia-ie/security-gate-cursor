import crypto from "node:crypto";
import { runCommand, parseCommandJson, redact } from "./execution.mjs";
import { canonicalRoot, createPrivateTempDir, removePrivateTempDir } from "./paths.mjs";
import { readConfinedFile } from "./storage.mjs";
import { createResult } from "./results.mjs";
import { newRunId, storeRun } from "./runs.mjs";
import { isObject, queryOsv, readNpmPackageLock, requestJson } from "./intelligence.mjs";
import { readCargoLock, readPythonRequirements } from "./package-inputs.mjs";

/**
 * Three independent signals about npm, Python (PyPI) and Rust (crates.io) dependencies, strongest first:
 *  1. known malware   - OSV "MAL-" records (OpenSSF malicious-packages), a finding;
 *  2. recent release  - a version published in the last few days, a signal to review, never a finding;
 *  3. suspicious code - GuardDog heuristics on direct npm and PyPI dependencies, opt-in, a finding that needs review.
 * None of them proves a package is safe.
 */

/** The one GuardDog release this build may run. The user installs it; the version is checked before every scan. */
export const GUARDDOG_PIN = Object.freeze({ package: "guarddog", version: "3.2.0", license: "Apache-2.0" });
export const RELEASE_DATE_BASE = "https://api.deps.dev/v3/systems/";
export const RELEASE_DATE_ENDPOINT = RELEASE_DATE_BASE + "npm/packages/";
/**
 * What each supported ecosystem is called by every service, and the file its packages are read from.
 * `guarddog` is null where GuardDog has no scanner; `registry` lists the hosts GuardDog downloads from.
 */
export const ECOSYSTEMS = Object.freeze({
  npm: Object.freeze({ osv: "npm", system: "npm", path: "package-lock.json", guarddog: "npm", registry: Object.freeze(["registry.npmjs.org"]) }),
  pypi: Object.freeze({ osv: "PyPI", system: "pypi", path: "requirements.txt", guarddog: "pypi", registry: Object.freeze(["pypi.org", "files.pythonhosted.org"]) }),
  cargo: Object.freeze({ osv: "crates.io", system: "cargo", path: "Cargo.lock", guarddog: null, registry: Object.freeze([]) })
});
const ecosystemOf = (item) => Object.hasOwn(ECOSYSTEMS, item?.ecosystem ?? "npm") ? item?.ecosystem ?? "npm" : null;
const MALWARE_ID = /^MAL-\d{4}-\d+$/;
const GUARDDOG_LABELS = new Set(["no_risks_detected", "low", "suspicious", "high_risk"]);
const DAY_MS = 86_400_000;
const safeText = (value) => redact(String(value)).replace(/[\u0000-\u001f]/g, " ").slice(0, 500);

function finding(kind, item, id, severity, message, extra = {}) {
  const ecosystem = ecosystemOf(item) ?? "npm";
  // npm fingerprints keep their original form so stored results stay comparable; other ecosystems are namespaced.
  const identity = ecosystem === "npm" ? [kind, item.name, item.version, id] : [kind, ecosystem, item.name, item.version, id];
  return { fingerprint: crypto.createHash("sha256").update(JSON.stringify(identity)).digest("hex"),
    kind, rule_id: safeText(id), ecosystem, package: item.name, version: item.version, severity, message: safeText(message),
    path: ECOSYSTEMS[ecosystem].path, line: Number.isSafeInteger(item.line) && item.line > 0 ? item.line : 1, source: kind === "suspicious_code" ? "guarddog" : "osv", ...extra };
}

/** Split OSV rows into live malware findings and withdrawn reports. A withdrawn report is never a finding. */
export function knownMalware(rows) {
  const findings = [], withdrawn = [];
  for (const row of rows) for (const record of row.vulns || []) {
    if (!MALWARE_ID.test(record?.id || "")) continue;
    if (typeof record.withdrawn === "string" && record.withdrawn) { withdrawn.push({ id: record.id, ecosystem: ecosystemOf(row) ?? "npm", package: row.name, version: row.version, withdrawn: record.withdrawn }); continue; }
    findings.push(finding("known_malware", row, record.id, "CRITICAL",
      record.identity_incomplete ? "Reported as malicious; the full record could not be read, so a withdrawal cannot be ruled out." : (typeof record.summary === "string" && record.summary ? record.summary : "Reported as a malicious package."),
      { reference: "https://osv.dev/vulnerability/" + record.id }));
  }
  return { findings, withdrawn };
}

/**
 * Look up when each exact version was published. A version the service does not know (for example a private
 * package) is reported as unknown; a failed request is an error and makes the check incomplete.
 * `system` is the api.deps.dev system the packages belong to: `npm`, `pypi` or `cargo`.
 * @param {any} options
 */
export async function releaseAges({ packages, system = "npm", minAgeDays = 7, fetchImpl = globalThis.fetch, endpoint = RELEASE_DATE_BASE + system + "/packages/", now = Date.now(), concurrency = 8, timeoutMs = 10_000, deadlineMs = 60_000, signal } = {}) {
  if (!["npm", "pypi", "cargo"].includes(system)) throw new Error("Unsupported release-date system.");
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
      if (!isObject(json) || json.versionKey?.name !== item.name || json.versionKey?.version !== item.version ||
        (json.versionKey.system !== undefined && String(json.versionKey.system).toLowerCase() !== system)) { failed.push(item); continue; }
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
 * Opt-in GuardDog scan of direct dependencies. GuardDog downloads each package from its registry (npm or PyPI) and
 * reads its code inside its own sandbox; the package is never installed or run, and the scan cannot see the project.
 * Each package may name its `ecosystem` (`npm` by default, or `pypi`); GuardDog has no scanner for Rust.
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
        const scanner = ECOSYSTEMS[ecosystemOf(item) ?? ""]?.guarddog;
        if (!scanner) throw new Error("GuardDog does not support this ecosystem.");
        const execution = await runner({ command, args: [scanner, "scan", item.name, "--version", item.version, "--output-format", "json"], cwd: temporary, env,
          timeoutMs: Math.max(1, Math.min(perPackageMs, deadline - Date.now())), maxOutputBytes: 4_000_000, signal });
        if (execution.timedOut || execution.cancelled || execution.overflowed || execution.exitCode !== 0) throw new Error("GuardDog did not complete.");
        const report = parseGuarddogReport(parseCommandJson(execution), item);
        outcome.scanned++;
        if (report.label === "low") outcome.low.push({ ecosystem: ecosystemOf(item), name: item.name, version: item.version, rules: report.rules });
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

/** Read every supported dependency input in the workspace. Only inputs that are present are returned. */
async function readInputs(root) {
  const inputs = [];
  const npm = await readNpmPackageLock(root);
  // A missing or unsupported npm lockfile is reported as "no npm input", as before this check covered other ecosystems.
  inputs.push({ ecosystem: "npm", present: npm.state !== "blocked", path: ECOSYSTEMS.npm.path, state: npm.state, error: npm.error,
    packages: npm.packages.map((item) => ({ ...item, ecosystem: "npm" })), skipped: npm.skipped });
  for (const [ecosystem, read] of /** @type {const} */ ([["pypi", readPythonRequirements], ["cargo", readCargoLock]])) {
    /** @type {any} */
    const input = await read(root);
    inputs.push({ ecosystem, present: input.present, path: input.path, state: input.state, error: input.error, packages: input.packages, skipped: input.skipped });
  }
  return inputs;
}

/**
 * Check npm, Python and Rust dependencies for malicious-package signals. Nothing is sent without network consent.
 * Inputs: package-lock.json (v2 or v3), requirements.txt with exact pins, and Cargo.lock.
 * @param {any} options
 */
export async function checkMaliciousPackages({ workspaceRoot, networkAllowed = false, minAgeDays = 7, guarddog = false, fetchImpl = globalThis.fetch, runner = runCommand, commands = { guarddog: "guarddog" }, now = Date.now(), maxPackages = 2000, signal } = {}) {
  if (!Number.isSafeInteger(minAgeDays) || minAgeDays < 1 || minAgeDays > 90) throw new Error("minAgeDays must be between 1 and 90.");
  const root = await canonicalRoot(workspaceRoot);
  const runId = newRunId();
  const all = await readInputs(root);
  const npmDeclared = all[0].present ? false : await readConfinedFile(root, "package.json", { optional: true }).then((bytes) => bytes !== null, () => true);
  const inputs = all.filter((input) => input.present);
  const coverageOf = Object.fromEntries(inputs.map((input) => [input.ecosystem, { ecosystem: input.ecosystem, path: input.path, input_state: input.state,
    requested: input.packages.length + input.skipped.length, checked: 0, skipped: input.packages.length + input.skipped.length }]));
  const scope = { kind: "malicious_packages", ecosystems: inputs.map((input) => input.ecosystem), inputs: Object.values(coverageOf) };
  const provenance = { sources: [], network_authorized: networkAllowed === true, network_destinations: [], min_age_days: minAgeDays, reachability: "not_assessed" };
  const signals = { recent_releases: [], unknown_release_date: [], withdrawn_reports: [], guarddog_low: [] };
  const done = (result) => Object.assign(result, { signals });
  if (!inputs.length) {
    return done(createResult({ runId, state: "not_run", scope, provenance, limitations: ["No supported dependency input was found: an npm lockfile (package-lock.json v2 or v3), a requirements.txt with exact pins, or a Cargo.lock. Nothing was checked."] }));
  }
  const errors = [], limitations = [];
  for (const input of inputs) {
    const file = input.path;
    if (input.state === "blocked") errors.push({ code: "input_unsupported", ecosystem: input.ecosystem, path: file, message: safeText(input.error || `${file} could not be read as a supported input.`) });
    else if (input.ecosystem === "pypi" && input.skipped.length) errors.push({ code: "packages_omitted", ecosystem: "pypi", path: file, lines: input.skipped.slice(0, 50).map((item) => item.line),
      message: `${input.skipped.length} line(s) of requirements.txt are not exact pins (name==version) and were not checked. Ranges, includes, URLs, options and inline comments are not supported.` });
    else if (input.ecosystem === "cargo" && input.skipped.length) errors.push({ code: "packages_omitted", ecosystem: "cargo", path: file, lines: input.skipped.slice(0, 50).map((item) => item.line),
      message: `${input.skipped.length} Cargo.lock package(s) come from git or a registry other than crates.io and were not checked.` });
  }
  // With another ecosystem present, a declared npm project without a supported lockfile must not go unmentioned.
  if (npmDeclared) errors.push({ code: "input_unsupported", ecosystem: "npm", path: ECOSYSTEMS.npm.path, message: "package.json was found without a supported npm lockfile (package-lock.json v2 or v3), so no npm package was checked." });
  const requested = inputs.reduce((sum, input) => sum + input.packages.length + input.skipped.length, 0);
  if (!inputs.some((input) => input.packages.length)) {
    if (!errors.length) return done(createResult({ runId, state: "not_run", scope, provenance, limitations: ["The dependency inputs list no registry packages. Nothing was checked."] }));
    return done(createResult({ runId, state: "partial", scope, provenance, errors, coverage: { requested, skipped: requested, errors: errors.length }, limitations: ["No package could be checked. See the errors for the inputs that are not supported."] }));
  }
  const checkable = inputs.filter((input) => input.packages.length);
  const guarddogHosts = [...new Set(checkable.flatMap((input) => ECOSYSTEMS[input.ecosystem].registry))];
  if (networkAllowed !== true) {
    return done(createResult({ runId, state: "blocked", scope, provenance, errors, coverage: { requested, skipped: requested, errors: errors.length },
      limitations: ["This check sends package names and versions to api.osv.dev and api.deps.dev" + (guarddog && guarddogHosts.length ? ", and GuardDog downloads packages from " + guarddogHosts.join(" and ") : "") + ". Allow network access to consent."] }));
  }
  const selected = checkable.map((input) => ({ ...input, packages: input.packages.slice(0, maxPackages) }));
  const npm = inputs.find((input) => input.ecosystem === "npm");
  if (npm && (npm.skipped.length || npm.packages.length > maxPackages)) errors.push({ code: "packages_omitted", message: "Some lockfile entries are unsupported or exceed the package limit and were not checked." });
  for (const input of checkable) if (input.ecosystem !== "npm" && input.packages.length > maxPackages) errors.push({ code: "packages_omitted", ecosystem: input.ecosystem, path: input.path, message: `${input.path} exceeds the package limit; only the first ${maxPackages} packages were checked.` });

  provenance.sources.push("osv_malicious_packages");
  provenance.network_destinations.push("api.osv.dev");
  const findings = [], reported = new Set(), failures = {};
  const key = (ecosystem, name, version) => ecosystem + ":" + name + "@" + version;
  for (const input of selected) {
    const osv = await queryOsv({ ecosystem: ECOSYSTEMS[input.ecosystem].osv, packages: input.packages, networkAllowed: true, fetchImpl, signal });
    const malware = knownMalware(osv.rows);
    signals.withdrawn_reports.push(...malware.withdrawn);
    findings.push(...malware.findings);
    for (const item of malware.findings) reported.add(key(item.ecosystem, item.package, item.version));
    failures[input.ecosystem] = { osv: osv.rows.filter((row) => row.errors.length).length, ages: 0 };
  }
  const osvFailed = Object.values(failures).reduce((sum, item) => sum + item.osv, 0);
  if (osvFailed) errors.push({ code: "osv_incomplete", message: `${osvFailed} package lookup(s) failed or returned invalid evidence.` });

  provenance.sources.push("release_age");
  provenance.network_destinations.push("api.deps.dev");
  for (const input of selected) {
    const ages = await releaseAges({ packages: input.packages, system: ECOSYSTEMS[input.ecosystem].system, minAgeDays, fetchImpl, now, signal });
    const tagged = (item) => ({ ...item, ecosystem: input.ecosystem });
    signals.recent_releases.push(...ages.recent.map(tagged));
    signals.unknown_release_date.push(...ages.unknown.map(tagged));
    failures[input.ecosystem].ages = ages.failed;
  }
  const agesFailed = Object.values(failures).reduce((sum, item) => sum + item.ages, 0);
  if (agesFailed) errors.push({ code: "release_age_incomplete", message: `The release date of ${agesFailed} package(s) could not be looked up.` });
  if (signals.recent_releases.length) limitations.push(`${signals.recent_releases.length} dependency version(s) were published less than ${minAgeDays} days ago. Most malicious releases are found within days; review them before trusting.`);
  if (signals.unknown_release_date.length) limitations.push(`${signals.unknown_release_date.length} dependency version(s) have no public release date (for example private packages).`);
  if (signals.withdrawn_reports.length) limitations.push(`${signals.withdrawn_reports.length} malware report(s) were withdrawn by their source and are not counted as findings.`);

  if (guarddog === true) {
    const direct = selected.filter((input) => ECOSYSTEMS[input.ecosystem].guarddog).flatMap((input) => input.packages.filter((item) => item.direct === true));
    provenance.sources.push("guarddog");
    provenance.network_destinations.push(...guarddogHosts);
    const scan = await scanWithGuarddog({ packages: direct, command: commands.guarddog, runner, signal });
    provenance.guarddog = { version: scan.version, direct_dependencies: scan.requested, scanned: scan.scanned };
    signals.guarddog_low = scan.low;
    errors.push(...scan.errors);
    for (const item of scan.findings) findings.push({ ...item, corroborated: reported.has(key(item.ecosystem, item.package, item.version)) });
    limitations.push("GuardDog scanned direct dependencies only. Its results are heuristic and need review.");
    if (selected.some((input) => input.ecosystem === "cargo")) limitations.push("GuardDog has no Rust support, so no Cargo.lock package was scanned by it. Rust packages were checked against known-malware reports and release dates only.");
  }
  if (selected.some((input) => input.ecosystem === "pypi")) limitations.push("Python coverage is limited to the exact pins in requirements.txt; packages they pull in are not resolved or checked.");
  limitations.push("Known-malware detection only covers packages already reported to OSV. A clean result does not show a package is safe.");
  for (const input of selected) {
    const entry = coverageOf[input.ecosystem];
    entry.checked = errors.length ? Math.max(0, input.packages.length - failures[input.ecosystem].osv - failures[input.ecosystem].ages) : entry.requested;
    entry.skipped = entry.requested - entry.checked;
  }
  const scanned = Math.min(requested, Object.values(coverageOf).reduce((sum, entry) => sum + entry.checked, 0));
  const state = signal?.aborted ? "cancelled" : errors.length ? "partial" : "completed";
  return done(createResult({ runId, state, scope, provenance, findings, errors, limitations,
    coverage: state === "completed" ? { requested, scanned: requested } : { requested, scanned, skipped: requested - scanned, errors: errors.length } }));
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
