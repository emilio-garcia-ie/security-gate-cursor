import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { migrateLegacyIntelligence, rollbackLegacyIntelligence, readIntelligenceSnapshot, refreshDependencyIntelligence } from "../src/intel-cache.mjs";

const response = (value) => new Response(JSON.stringify(value));
const catalog = () => ({ catalogVersion: "fixture-v1", dateReleased: new Date().toISOString(), count: 1, vulnerabilities: [{ cveID: "CVE-2024-1000" }] });
async function fixture(use) {
  const root = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { alpha: "^1" } }, "node_modules/alpha": { version: "1.2.3" } } }));
    await use(root);
  } finally { await removePrivateTempDir(root); }
}

test("legacy migration and rollback preserve every original byte and refuse changed imports", async () => fixture(async (root) => {
  const cache = path.join(root, ".security-gate/cache");
  await fs.mkdir(cache, { recursive: true });
  const originals = { "kev.json": JSON.stringify(catalog()), "osv-samples.json": '[{"name":"alpha","version":"1.2.3","vulns":0}]', "intel-meta.json": "{malformed" };
  for (const [file, body] of Object.entries(originals)) await fs.writeFile(path.join(cache, file), body);
  const preview = await migrateLegacyIntelligence(root);
  assert.equal(preview.dry_run, true);
  assert.equal(preview.inventory.find((item) => item.file === "intel-meta.json").status, "malformed");
  assert.equal(await fs.stat(path.join(cache, "v2")).then(() => true, () => false), false);
  const migrated = await migrateLegacyIntelligence(root, { dryRun: false });
  const again = await migrateLegacyIntelligence(root, { dryRun: false });
  assert.equal(migrated.artifact, again.artifact);
  assert.equal(migrated.result.verdict, "unknown");
  assert.equal(migrated.result.legacy_records["osv-samples.json"][0].identity_verified, false);
  for (const [file, body] of Object.entries(originals)) assert.equal(await fs.readFile(path.join(cache, file), "utf8"), body);
  await fs.appendFile(path.join(root, migrated.artifact), " ");
  await assert.rejects(() => rollbackLegacyIntelligence(root, migrated), /changed/);
  await fs.writeFile(path.join(root, migrated.artifact), migrated.serialized);
  await rollbackLegacyIntelligence(root, migrated);
  for (const [file, body] of Object.entries(originals)) assert.equal(await fs.readFile(path.join(cache, file), "utf8"), body);
}));

test("snapshot refresh uses hydrated identity, records coverage and rejects corrupt v2 without legacy fallback", async () => fixture(async (root) => {
  const result = await refreshDependencyIntelligence(root, { networkAllowed: true, fetchImpl: async (url) => {
    if (url.includes("cisa.gov")) return response(catalog());
    if (url.includes("/vulns/")) return response({ id: "GHSA-fixture", modified: new Date().toISOString(), aliases: ["CVE-2024-1000"], related: ["CVE-2024-9999"] });
    return response({ results: [{ vulns: [{ id: "GHSA-fixture", modified: new Date().toISOString() }] }] });
  } });
  assert.equal(result.state, "completed");
  assert.equal(result.findings[0].kev_match, true);
  assert.equal((await readIntelligenceSnapshot(root)).run_id, result.run_id);
  await fs.writeFile(path.join(root, ".security-gate/cache/v2/snapshot.json"), "{broken");
  await assert.rejects(() => readIntelligenceSnapshot(root));
}));

test("KEV errors and omitted packages remain partial and no network runs without consent", async () => fixture(async (root) => {
  let calls = 0;
  const fetchImpl = async (url) => { calls++; return response(url.includes("cisa.gov") ? {} : { results: [{}] }); };
  assert.equal((await refreshDependencyIntelligence(root, { fetchImpl })).state, "blocked");
  assert.equal(calls, 0);
  const partial = await refreshDependencyIntelligence(root, { fetchImpl, networkAllowed: true });
  assert.equal(partial.verdict, "unknown");
  assert.equal(partial.state, "partial");
}));

test("cache parent symlinks cannot redirect refresh writes", async () => fixture(async (root) => {
  const outside = await createPrivateTempDir();
  try {
    await fs.symlink(outside, path.join(root, ".security-gate"));
    await assert.rejects(() => refreshDependencyIntelligence(root, { networkAllowed: true, fetchImpl: async (url) => response(url.includes("cisa.gov") ? catalog() : { results: [{}] }) }));
    assert.deepEqual(await fs.readdir(outside), []);
  } finally { await removePrivateTempDir(outside); }
}));

test("stale snapshots become unknown in memory without changing stored bytes", async () => fixture(async (root) => {
  const result = await refreshDependencyIntelligence(root, { networkAllowed: true, fetchImpl: async (url) => response(url.includes("cisa.gov") ? catalog() : { results: [{}] }) });
  const file = path.join(root, ".security-gate/cache/v2/snapshot.json");
  const before = await fs.readFile(file);
  const stale = await readIntelligenceSnapshot(root, { now: Date.parse(result.completed_at) + 2 * 86400000 });
  assert.equal(stale.state, "partial");
  assert.equal(stale.verdict, "unknown");
  assert.deepEqual(await fs.readFile(file), before);
}));

test("explicit package cap counts omitted packages in total requested coverage", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/alpha": { version: "1.2.3" }, "node_modules/beta": { version: "2.0.0" } } }));
  const result = await refreshDependencyIntelligence(root, { networkAllowed: true, maxPackages: 1, fetchImpl: async (url) => response(url.includes("cisa.gov") ? catalog() : { results: [{}] }) });
  assert.equal(result.state, "partial");
  assert.equal(result.coverage.requested, 2);
  assert.equal(result.coverage.scanned, 1);
  assert.equal(result.coverage.skipped, 1);
}));

test("unknown legacy versions stop migration and create no v2 data", async () => fixture(async (root) => {
  const cache = path.join(root, ".security-gate/cache"); await fs.mkdir(cache, { recursive: true });
  await fs.writeFile(path.join(cache, "intel-meta.json"), '{"schema_version":99}');
  await assert.rejects(() => migrateLegacyIntelligence(root, { dryRun: false }), /Unknown/);
  assert.equal(await fs.stat(path.join(cache, "v2")).then(() => true, () => false), false);
}));
