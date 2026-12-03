import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { runCommand, redact, parseCommandJson } from "./execution.mjs";
import { createPrivateTempDir, removePrivateTempDir, canonicalRoot } from "./paths.mjs";
import { readConfinedFile, writeJsonAtomically } from "./storage.mjs";
import { createResult, assertResult } from "./results.mjs";
import { newRunId, storeRun } from "./runs.mjs";
import { isObject, parseNpmPackageLock } from "./intelligence.mjs";

const levels = ["info", "low", "moderate", "high", "critical"];
const nonnegative = (value) => Number.isSafeInteger(value) && value >= 0;
const nonempty = (value) => typeof value === "string" && value.length > 0;
const safeText = (value) => redact(String(value)).replace(/[\u0000-\u001f]/g, " ").slice(0, 1000);
function finding(ecosystem, name, id, severity = "unknown", message = "Dependency advisory reported.") {
  return { fingerprint: crypto.createHash("sha256").update(JSON.stringify([ecosystem, name, id])).digest("hex"), rule_id: safeText(id), package: safeText(name), severity: severity.toUpperCase(), message: safeText(message), path: { npm: "package-lock.json", pip: "requirements.txt", cargo: "Cargo.lock" }[ecosystem], line: 1, source: ecosystem, reachability: "not_assessed" };
}
function invalid(message) { throw new Error(message); }

/** Versioned adapters validate semantic coverage, not merely successful JSON parsing. */
export function parseAuditOutput(ecosystem, value) {
  if (!isObject(value) || value.error) invalid("Auditor returned an invalid report.");
  const findings = [], errors = [];
  let dependencyCount = 0;
  if (ecosystem === "npm") {
    const counts = value.metadata?.vulnerabilities;
    if (value.auditReportVersion !== 2 || !isObject(value.vulnerabilities) || !isObject(counts) || !levels.every((level) => nonnegative(counts[level])) || !nonnegative(counts.total) || counts.total !== levels.reduce((sum, level) => sum + counts[level], 0) || counts.total !== Object.keys(value.vulnerabilities).length || !nonnegative(value.metadata?.dependencies?.total)) invalid("Invalid npm audit v2 coverage or totals.");
    dependencyCount = value.metadata.dependencies.total;
    const observed = Object.fromEntries(levels.map((level) => [level, 0]));
    for (const [name, row] of Object.entries(value.vulnerabilities)) {
      if (!isObject(row) || row.name !== name || !levels.includes(row.severity) || !Array.isArray(row.via) || !row.via.length || !row.via.every((entry) => nonempty(entry) || (isObject(entry) && (nonempty(entry.name) || nonempty(entry.title)))) || !Array.isArray(row.nodes) || !row.nodes.length) invalid("Malformed npm vulnerability.");
      observed[row.severity]++;
      findings.push(finding("npm", name, "npm:" + name, row.severity));
    }
    if (levels.some((level) => observed[level] !== counts[level])) invalid("npm severity totals contradict the findings.");
  } else if (ecosystem === "pip") {
    if (!Array.isArray(value.dependencies) || !Array.isArray(value.fixes) || value.fixes.length) invalid("Invalid pip-audit JSON format or unexpected fixes.");
    dependencyCount = value.dependencies.length;
    for (const row of value.dependencies) {
      if (!isObject(row) || !nonempty(row.name)) invalid("Malformed Python dependency.");
      if (row.skip_reason !== undefined) { errors.push("A Python dependency was skipped."); continue; }
      if (!nonempty(row.version) || !Array.isArray(row.vulns)) invalid("Incomplete Python dependency evidence.");
      for (const vulnerability of row.vulns) {
        if (!isObject(vulnerability) || !nonempty(vulnerability.id) || !Array.isArray(vulnerability.fix_versions) || !vulnerability.fix_versions.every(nonempty)) invalid("Malformed Python advisory.");
        findings.push(finding("pip", row.name, vulnerability.id));
      }
    }
  } else if (ecosystem === "cargo") {
    const vulns = value.vulnerabilities;
    if (!isObject(vulns) || !Array.isArray(vulns.list) || !nonnegative(vulns.count) || vulns.count !== vulns.list.length || vulns.found !== Boolean(vulns.count) || !nonnegative(value.lockfile?.["dependency-count"]) || !isObject(value.database) || !nonnegative(value.database["advisory-count"]) || !nonempty(value.database["last-commit"]) || !isObject(value.settings) || !Array.isArray(value.settings.ignore) || !isObject(value.warnings)) invalid("Invalid cargo-audit report.");
    dependencyCount = value.lockfile["dependency-count"];
    const databaseTime = Date.parse(value.database["last-updated"]);
    if (!Number.isFinite(databaseTime) || databaseTime > Date.now() + 300000 || Date.now() - databaseTime > 7 * 86400000) errors.push("RustSec database freshness is unknown or stale.");
    if (value.settings.ignore.length || value.settings.severity || value.settings.target_arch?.length || value.settings.target_os?.length) errors.push("RustSec filtering reduces audit coverage.");
    for (const list of Object.values(value.warnings)) {
      if (!Array.isArray(list)) invalid("Malformed RustSec warnings.");
      if (list.length) errors.push("RustSec reported additional warnings; review required.");
    }
    for (const row of vulns.list) {
      if (!nonempty(row?.advisory?.id) || !nonempty(row?.package?.name)) invalid("Malformed RustSec advisory.");
      findings.push(finding("cargo", row.package.name, row.advisory.id));
    }
  } else invalid("Unsupported auditor.");
  if (!dependencyCount) errors.push("Auditor established zero dependency coverage.");
  return { findings, errors, dependencyCount };
}

export async function detectDependencyAuditManifests(root) {
  const result = {};
  for (const [ecosystem, names] of Object.entries({ npm: ["package.json"], pip: ["requirements.txt", "pyproject.toml"], cargo: ["Cargo.toml"] })) {
    result[ecosystem] = false;
    for (const name of names) {
      try { await fs.lstat(path.join(root, name)); result[ecosystem] = true; }
      catch (error) { if (error.code !== "ENOENT") result[ecosystem] = true; }
    }
  }
  return result;
}

async function prepare(root, temporary, ecosystem) {
  const copy = async (name) => {
    const bytes = await readConfinedFile(root, name);
    await fs.writeFile(path.join(temporary, name), bytes, { mode: 0o600 });
    return bytes.toString("utf8");
  };
  if (ecosystem === "npm") {
    const manifest = JSON.parse(await copy("package.json"));
    if (!isObject(manifest)) invalid("Malformed package manifest.");
    const lock = parseNpmPackageLock(JSON.parse(await copy("package-lock.json")));
    if (lock.state !== "completed") invalid("A complete supported npm lockfile is required.");
    // An isolated cwd plus empty config files prevents project/user audit overrides.
    await fs.writeFile(path.join(temporary, "user.npmrc"), "");
    await fs.writeFile(path.join(temporary, "global.npmrc"), "");
    // npm counts workspace members and their links in its dependency total.
    return { command: "npm", expectedCount: lock.packages.length + (lock.local?.length ?? 0), args: ["audit", "--json", "--ignore-scripts", "--audit-level=info", "--include=dev", "--include=optional", "--include=peer", "--registry=https://registry.npmjs.org", "--userconfig=" + path.join(temporary, "user.npmrc"), "--globalconfig=" + path.join(temporary, "global.npmrc"), "--cache=" + path.join(temporary, "npm-cache")], destinations: ["registry.npmjs.org"] };
  }
  if (ecosystem === "pip") {
    const requirements = await copy("requirements.txt");
    const lines = requirements.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
    if (!lines.length || !lines.every((line) => /^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9.!+_-]*$/.test(line))) invalid("Python auditing requires plain exact pins without includes, URLs, build inputs, or options.");
    return { command: "pip-audit", expectedCount: lines.length, args: ["--format", "json", "--requirement", "requirements.txt", "--no-deps", "--disable-pip", "--strict", "--progress-spinner=off", "--cache-dir", path.join(temporary, "pip-cache")], destinations: ["pypi.org"], limitations: ["Python coverage is limited to the explicitly pinned requirements; transitive completeness is not inferred."] };
  }
  await copy("Cargo.lock");
  return { command: "cargo-audit", args: ["audit", "--json", "--file", "Cargo.lock", "--db", path.join(temporary, "rustsec-db"), "--url", "https://github.com/RustSec/advisory-db", "--no-yanked"], destinations: ["github.com"], limitations: ["Yanked-crate checks are disabled; RustSec advisory analysis only."] };
}

/** @param {any} options */
export async function auditDependencies({ workspaceRoot, runner = runCommand, outputPath, networkAllowed = false, signal } = {}) {
  const root = await canonicalRoot(workspaceRoot);
  const manifests = await detectDependencyAuditManifests(root);
  const ecosystems = Object.keys(manifests).filter((key) => manifests[key]);
  const results = [], findings = [], errors = [], destinations = new Set(), limitations = [];
  let cancelled = signal?.aborted === true;
  if (ecosystems.length && networkAllowed !== true) limitations.push("Auditors may send dependency names and versions to advisory services. Pass --allow-network to consent.");
  else for (const ecosystem of ecosystems) {
    let temporary;
    let parsed;
    try {
      if (signal?.aborted) { cancelled = true; throw new Error("Audit cancelled."); }
      temporary = await createPrivateTempDir();
      const task = await prepare(root, temporary, ecosystem);
      for (const destination of task.destinations) destinations.add(destination);
      limitations.push(...(task.limitations || []));
      const execution = await runner({ command: task.command, args: task.args, cwd: temporary, env: { PIP_CONFIG_FILE: process.platform === "win32" ? "NUL" : "/dev/null", CARGO_HOME: path.join(temporary, "cargo-home"), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null" }, timeoutMs: 60000, maxOutputBytes: 2_000_000, signal });
      cancelled ||= execution.cancelled === true;
      if (execution.timedOut || execution.cancelled || execution.overflowed || execution.signal || ![0, 1].includes(execution.exitCode)) invalid("Auditor execution failed.");
      parsed = parseAuditOutput(ecosystem, parseCommandJson(execution));
      findings.push(...parsed.findings);
      if (task.expectedCount !== undefined && task.expectedCount !== parsed.dependencyCount) parsed.errors.push("Auditor dependency count differs from the requested input.");
      if (execution.exitCode !== (parsed.findings.length ? 1 : 0)) parsed.errors.push("Auditor exit status contradicts parsed findings.");
      if (parsed.errors.length) invalid(parsed.errors.join(" "));
      results.push({ ecosystem, state: "completed", finding_count: parsed.findings.length, dependency_count: parsed.dependencyCount });
    } catch {
      errors.push({ code: "audit_incomplete", ecosystem, message: "Auditor unavailable, input unsupported, or result incomplete. Check the required manifest, lockfile and installed auditor." });
      results.push({ ecosystem, state: "partial", finding_count: parsed?.findings.length ?? 0 });
    } finally { if (temporary) await removePrivateTempDir(temporary); }
  }
  const scanned = results.filter((item) => item.state === "completed").length;
  const state = !ecosystems.length ? "not_run" : networkAllowed !== true ? "blocked" : cancelled ? "cancelled" : errors.length ? "partial" : "completed";
  const result = createResult({ runId: newRunId(), state, findings, errors, coverage: { requested: ecosystems.length, scanned, skipped: ecosystems.length - scanned, errors: errors.length }, scope: { kind: "dependencies", ecosystems }, provenance: { engines: ecosystems, network_authorized: networkAllowed === true, network_destinations: [...destinations], reachability: "not_assessed" }, limitations: [...new Set(limitations)] });
  result.results = results;
  if (outputPath) await writeJsonAtomically(outputPath, result, { workspaceRoot: root, validate: assertResult });
  return result;
}

/**
 * Run the audit beside a code check and return it as a separate, self-describing result.
 * It never changes the code check's own state or verdict. Without network consent nothing is sent.
 * @param {any} options
 */
export async function auditDependenciesForCheck({ workspaceRoot, networkAllowed = false, runner, signal } = {}) {
  let audit;
  try { audit = await auditDependencies({ workspaceRoot, networkAllowed: networkAllowed === true, ...(runner ? { runner } : {}), signal }); }
  catch {
    audit = createResult({ runId: newRunId(), state: "failed", scope: { kind: "dependencies" }, provenance: { network_authorized: networkAllowed === true, network_destinations: [] },
      errors: [{ code: "audit_unavailable", message: "The dependency audit could not be prepared for this workspace." }] });
  }
  let stored = true;
  try { await storeRun(workspaceRoot, audit); } catch { stored = false; }
  return { run_id: audit.run_id, stored, state: audit.state, verdict: audit.verdict, coverage: audit.coverage, findings: audit.findings,
    results: audit.results ?? [], errors: audit.errors, limitations: audit.limitations,
    network_authorized: audit.provenance.network_authorized === true, network_destinations: audit.provenance.network_destinations ?? [],
    note: "Advisories for declared dependencies only. Reachability is not assessed. Malicious packages are reported separately. A pass is not a guarantee." };
}

/** Exit code for a code check combined with optional dependency results: findings 1, anything incomplete 2. */
export function combinedExitCode(check, ...extras) {
  const code = (result) => result.state !== "completed" ? 2 : result.verdict === "findings" ? 1 : 0;
  return Math.max(code(check), ...extras.map((extra) => !extra || extra.state === "not_run" ? 0 : code(extra)));
}

export function dependencyAuditExitCode(report) {
  assertResult(report);
  return report.state !== "completed" ? 2 : report.verdict === "findings" ? 1 : 0;
}
