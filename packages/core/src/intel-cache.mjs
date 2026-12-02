import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { readConfinedFile, confinedPath, writeJsonAtomically } from "./storage.mjs";
import { createResult, assertResult } from "./results.mjs";
import { newRunId } from "./runs.mjs";
import { KEV_ENDPOINT, OSV_BATCH_ENDPOINT, readNpmPackageLock, queryOsvNpm, requestJson, validateKev, isObject, extractOsvCves } from "./intelligence.mjs";

const snapshotPath = ".security-gate/cache/v2/snapshot.json";
const hash = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const timestamp = (value) => typeof value === "string" && Number.isFinite(Date.parse(value));

export function validateIntelligenceSnapshot(record) {
  assertResult(record);
  if (!Array.isArray(record.findings) || !Array.isArray(record.errors) || !Array.isArray(record.limitations) || !timestamp(record.completed_at) || !isObject(record.provenance) || !["refresh", "legacy_import"].includes(record.provenance.source) || record.scope?.kind !== "dependencies" || !isObject(record.intelligence) || !Array.isArray(record.intelligence.rows) || record.intelligence.reachability !== "not_assessed") throw new Error("Invalid intelligence snapshot.");
  if (record.intelligence.kev !== null) validateKev(record.intelligence.kev);
  for (const row of record.intelligence.rows) {
    if (!isObject(row) || typeof row.name !== "string" || typeof row.version !== "string" || !Array.isArray(row.vulns) || !Array.isArray(row.errors)) throw new Error("Invalid cached package evidence.");
    if (row.vulns.some((vulnerability) => !isObject(vulnerability) || typeof vulnerability.id !== "string" || !vulnerability.id || !timestamp(vulnerability.modified))) throw new Error("Malformed cached vulnerability evidence.");
  }
  if (record.provenance.source === "refresh" && (record.findings.length !== record.intelligence.rows.reduce((count, row) => count + row.vulns.length, 0) || record.coverage.scanned !== record.intelligence.rows.filter((row) => !row.errors.length).length)) throw new Error("Snapshot findings or coverage contradict package evidence.");
  if (record.state === "completed" && (record.coverage.requested === 0 || record.coverage.skipped > 0 || record.provenance.source !== "refresh" || !record.intelligence.kev || record.intelligence.rows.length !== record.coverage.requested || record.intelligence.rows.some((row) => row.errors.length))) throw new Error("Incomplete cache cannot be completed.");
  return record;
}

/** @param {string} root @param {any} options */
export async function refreshDependencyIntelligence(root, { networkAllowed = false, maxPackages = 5000, fetchImpl = globalThis.fetch, signal } = {}) {
  if (!Number.isSafeInteger(maxPackages) || maxPackages < 1 || maxPackages > 5000) throw new Error("maxPackages must be between 1 and 5000.");
  const lock = await readNpmPackageLock(root);
  const runId = newRunId();
  const requested = lock.packages.length + lock.skipped.length;
  const scope = { kind: "dependencies", content_source: "package-lock.json" };
  if (networkAllowed !== true || lock.state === "blocked" || requested === 0) {
    const state = lock.state === "blocked" ? "blocked" : !requested ? "not_run" : "blocked";
    return createResult({ runId, state, scope, coverage: { requested, skipped: requested }, provenance: { source: "refresh", network_destinations: [] }, limitations: [lock.error, networkAllowed !== true ? "Network access was not authorized; no OSV or CISA request was made." : null].filter(Boolean) });
  }
  // Check state-directory confinement before any network request.
  await confinedPath(root, snapshotPath, { createParents: true });
  const errors = [];
  let kev = null;
  try { kev = validateKev(await requestJson(KEV_ENDPOINT, { fetchImpl, signal })); }
  catch { errors.push({ code: "kev_unavailable", message: "CISA KEV request failed or returned invalid evidence." }); }
  const selected = lock.packages.slice(0, maxPackages);
  const osv = await queryOsvNpm({ packages: selected, fetchImpl, networkAllowed: true, signal });
  const omitted = lock.packages.length - selected.length;
  if (omitted || lock.skipped.length) errors.push({ code: "packages_omitted", message: "Some requested packages were unsupported or exceeded the explicit package limit." });
  for (const row of osv.rows) if (row.errors.length) errors.push({ code: "osv_incomplete", message: "A package has incomplete OSV evidence." });
  const kevIds = new Set(kev?.vulnerabilities.map((item) => item.cveID) || []);
  const findings = osv.rows.flatMap((row) => row.vulns.map((vulnerability) => ({
    fingerprint: hash(JSON.stringify([row.path, row.name, row.version, vulnerability.id])),
    rule_id: vulnerability.id, package: row.name, version: row.version, path: "package-lock.json", line: 1,
    message: "OSV reports an advisory for this locked package version.", severity: "UNKNOWN",
    aliases: vulnerability.aliases || [], related: vulnerability.related || [],
    kev_match: kev ? extractOsvCves([vulnerability]).some((id) => kevIds.has(id)) : null,
    identity_complete: vulnerability.identity_incomplete !== true, reachability: "not_assessed"
  })));
  const result = createResult({
    runId, scope, state: signal?.aborted ? "cancelled" : errors.length ? "partial" : "completed",
    findings, errors, coverage: { requested, scanned: osv.coverage.scanned, skipped: requested - osv.coverage.scanned, errors: errors.length },
    provenance: { source: "refresh", network_authorized: true, network_destinations: [new URL(OSV_BATCH_ENDPOINT).hostname, new URL(KEV_ENDPOINT).hostname], queried_at: new Date().toISOString() },
    limitations: ["Locked versions are queried; node_modules contents and runtime reachability are not assessed.", ...(omitted ? [omitted + " packages omitted by maxPackages."] : [])]
  });
  result.intelligence = { kev, rows: osv.rows, reachability: "not_assessed", omitted, unsupported: lock.skipped.length };
  await writeJsonAtomically(path.join(root, snapshotPath), result, { workspaceRoot: root, validate: validateIntelligenceSnapshot });
  return result;
}

export async function readIntelligenceSnapshot(root, { now = Date.now(), maxAgeMs = 86400000 } = {}) {
  if (!Number.isFinite(now) || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 1) throw new Error("Invalid freshness bounds.");
  const bytes = await readConfinedFile(root, snapshotPath, { maxBytes: 16_000_000, optional: true });
  if (bytes === null) return null;
  const record = validateIntelligenceSnapshot(JSON.parse(bytes.toString("utf8")));
  const age = now - Date.parse(record.completed_at);
  record.cache_age_ms = Math.max(age, 0);
  if (age > maxAgeMs || age < -300000) {
    record.state = "partial"; record.verdict = "unknown";
    record.errors.push({ code: "cache_stale", message: "Intelligence cache is stale or its timestamp is in the future." });
    record.coverage.errors++;
    record.limitations.push("Refresh with explicit network consent before relying on current advisory coverage.");
  }
  return record;
}

/** Legacy records are evidence only; they never inherit a completed verdict. */
export async function migrateLegacyIntelligence(root, { dryRun = true } = {}) {
  const inventory = [];
  const legacyRecords = {};
  for (const file of ["kev.json", "osv-samples.json", "intel-meta.json"]) {
    const bytes = await readConfinedFile(root, ".security-gate/cache/" + file, { optional: true });
    if (bytes === null) { inventory.push({ file, status: "absent", sha256: null }); continue; }
    let status = "valid";
    try {
      const value = JSON.parse(bytes.toString("utf8"));
      if (isObject(value) && Object.hasOwn(value, "schema_version") && ![1, "1"].includes(value.schema_version)) status = "unknown_version";
      else if (file === "kev.json") validateKev(value);
      else if (file === "osv-samples.json" ? !Array.isArray(value) || !value.every((row) => isObject(row) && typeof row.name === "string" && typeof row.version === "string") : !isObject(value)) status = "malformed";
      if (status === "valid") {
        // Preserve useful legacy data with its original semantics; omit private metadata paths.
        legacyRecords[file] = file === "kev.json" ? value : file === "osv-samples.json" ? value.map((row) => ({ name: row.name, version: row.version, reported_count: Number.isSafeInteger(row.vulns) ? row.vulns : null, identity_verified: false })) : { updated_at: value.updated_at ?? null, features: isObject(value.features) ? value.features : {} };
      }
    } catch { status = "malformed"; }
    inventory.push({ file, status, sha256: hash(bytes) });
  }
  if (dryRun || inventory.every((item) => item.status === "absent")) return { dry_run: true, inventory };
  if (inventory.some((item) => item.status === "unknown_version")) throw new Error("Unknown legacy schema version; migration refused.");
  const migrationHash = hash(JSON.stringify(inventory));
  const artifact = ".security-gate/cache/v2/legacy-import-" + migrationHash + ".json";
  const existing = await readConfinedFile(root, artifact, { optional: true });
  let result;
  if (existing) result = validateIntelligenceSnapshot(JSON.parse(existing.toString("utf8")));
  else {
    result = createResult({ runId: "legacy-" + migrationHash, state: "partial", scope: { kind: "dependencies" }, coverage: { requested: 0 }, provenance: { source: "legacy_import", inventory }, limitations: ["Legacy coverage, identity, and freshness are unverified. Original source files remain unchanged."] });
    result.intelligence = { kev: null, rows: [], reachability: "not_assessed" };
    result.legacy_records = legacyRecords;
    await writeJsonAtomically(path.join(root, artifact), result, { workspaceRoot: root, validate: validateIntelligenceSnapshot });
  }
  const serialized = existing?.toString("utf8") ?? JSON.stringify(result, null, 2) + "\n";
  return { dry_run: false, inventory, artifact, sha256: hash(serialized), serialized, result };
}

export async function rollbackLegacyIntelligence(root, migration) {
  if (!/^\.security-gate\/cache\/v2\/legacy-import-[a-f0-9]{64}\.json$/.test(migration?.artifact || "") || !/^[a-f0-9]{64}$/.test(migration.sha256 || "")) throw new Error("Invalid rollback target.");
  const bytes = await readConfinedFile(root, migration.artifact);
  const result = validateIntelligenceSnapshot(JSON.parse(bytes.toString("utf8")));
  if (result.provenance.source !== "legacy_import" || hash(bytes) !== migration.sha256) throw new Error("Migration artifact changed; rollback refused.");
  await fs.unlink(await confinedPath(root, migration.artifact));
}
