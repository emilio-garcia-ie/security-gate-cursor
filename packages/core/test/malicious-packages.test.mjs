import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { checkMaliciousPackages, checkMaliciousPackagesForCheck, knownMalware, parseGuarddogReport, releaseAges, scanWithGuarddog, GUARDDOG_PIN } from "../src/malicious-packages.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { readRun } from "../src/runs.mjs";

const NOW = Date.parse("2026-12-01T00:00:00Z");
const tarball = (name, version) => `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`;
async function workspace() {
  const root = await createPrivateTempDir();
  await fs.writeFile(path.join(root, "package.json"), JSON.stringify({ name: "app", dependencies: { good: "1.0.0", fresh: "1.0.0" } }));
  await fs.writeFile(path.join(root, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, packages: {
    "": { name: "app", dependencies: { good: "1.0.0", fresh: "1.0.0" } },
    "node_modules/good": { version: "1.0.0", resolved: tarball("good", "1.0.0"), dependencies: { evil: "2.0.0" } },
    "node_modules/fresh": { version: "1.0.0", resolved: tarball("fresh", "1.0.0") },
    "node_modules/evil": { version: "2.0.0", resolved: tarball("evil", "2.0.0") } } }));
  return root;
}
const json = (value, status = 200) => ({ ok: status === 200, status, json: async () => value });

/** A stand-in for OSV and the release-date service. Records every requested URL. */
function services({ malware = { evil: "MAL-2026-1" }, withdrawn = false, published = { fresh: "2026-11-29T00:00:00Z" }, missing = [], failAges = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    calls.push(String(url));
    const address = new URL(url);
    if (address.hostname === "api.osv.dev" && address.pathname === "/v1/querybatch") {
      const { queries } = JSON.parse(options.body);
      return json({ results: queries.map((query) => malware[query.package.name] ? { vulns: [{ id: malware[query.package.name], modified: "2026-11-01T00:00:00Z" }] } : {}) });
    }
    if (address.hostname === "api.osv.dev") {
      const id = decodeURIComponent(address.pathname.split("/").pop());
      return json({ id, modified: "2026-11-01T00:00:00Z", summary: "Malicious code in evil (npm)", ...(withdrawn ? { withdrawn: "2026-11-02T00:00:00Z" } : {}) });
    }
    if (address.hostname === "api.deps.dev") {
      if (failAges) return json({}, 500);
      const [, name, , version] = address.pathname.replace("/v3/systems/npm/packages/", "/").split("/").map(decodeURIComponent);
      if (missing.includes(name)) return json({}, 404);
      return json({ versionKey: { system: "NPM", name, version }, publishedAt: published[name] ?? "2024-01-01T00:00:00Z" });
    }
    throw new Error("Unexpected destination " + address.hostname);
  };
  return { fetchImpl, calls };
}
const guarddogReport = (name, version, label, results = {}) => JSON.stringify({ package: name, package_version: version, issues: 0, errors: {}, results, risks: [], risk_score: { score: label === "high_risk" ? 8 : 0, label } });

test("nothing is sent without network consent", async () => {
  const root = await workspace();
  try {
    const { fetchImpl, calls } = services();
    let ran = 0;
    const result = await checkMaliciousPackages({ workspaceRoot: root, fetchImpl, guarddog: true, runner: async () => { ran++; return { exitCode: 0, stdout: "" }; } });
    assert.equal(result.state, "blocked");
    assert.equal(result.verdict, "unknown");
    assert.deepEqual(result.provenance.network_destinations, []);
    assert.equal(calls.length, 0);
    assert.equal(ran, 0);
    assert.match(result.limitations[0], /registry\.npmjs\.org/);
  } finally { await removePrivateTempDir(root); }
});

test("a reported malicious package is a critical finding and a recent release is a signal", async () => {
  const root = await workspace();
  try {
    const { fetchImpl, calls } = services();
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl, now: NOW });
    assert.equal(result.state, "completed");
    assert.equal(result.verdict, "findings");
    assert.equal(result.findings.length, 1);
    assert.deepEqual([result.findings[0].kind, result.findings[0].package, result.findings[0].version, result.findings[0].rule_id, result.findings[0].severity], ["known_malware", "evil", "2.0.0", "MAL-2026-1", "CRITICAL"]);
    assert.deepEqual(result.signals.recent_releases.map((item) => [item.name, item.age_days, item.direct]), [["fresh", 2, true]]);
    assert.deepEqual(result.coverage, { requested: 3, scanned: 3, skipped: 0, errors: 0 });
    assert.deepEqual(result.provenance.network_destinations, ["api.osv.dev", "api.deps.dev"]);
    assert.ok(calls.every((url) => ["api.osv.dev", "api.deps.dev"].includes(new URL(url).hostname)));
    assert.match(result.limitations.join(" "), /published less than 7 days ago/);
  } finally { await removePrivateTempDir(root); }
});

test("a clean tree passes, with the limit of the check stated", async () => {
  const root = await workspace();
  try {
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: services({ malware: {}, published: {} }).fetchImpl, now: NOW });
    assert.equal(result.state, "completed");
    assert.equal(result.verdict, "pass");
    assert.deepEqual(result.signals.recent_releases, []);
    assert.match(result.limitations.join(" "), /does not show a package is safe/);
  } finally { await removePrivateTempDir(root); }
});

test("a withdrawn malware report is disclosed but is not a finding", async () => {
  const root = await workspace();
  try {
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: services({ withdrawn: true, published: {} }).fetchImpl, now: NOW });
    assert.equal(result.verdict, "pass");
    assert.deepEqual(result.signals.withdrawn_reports.map((item) => item.id), ["MAL-2026-1"]);
  } finally { await removePrivateTempDir(root); }
  assert.equal(knownMalware([{ name: "a", version: "1.0.0", vulns: [{ id: "GHSA-aaaa-bbbb-cccc" }, { id: "MAL-2026-2", identity_incomplete: true }] }]).findings.length, 1);
});

test("a failed release-date lookup makes the check incomplete; an unknown package does not", async () => {
  const root = await workspace();
  try {
    const failed = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: services({ failAges: true }).fetchImpl, now: NOW });
    assert.equal(failed.state, "partial");
    assert.equal(failed.verdict, "unknown");
    assert.equal(failed.findings.length, 1);
    assert.ok(failed.errors.some((error) => error.code === "release_age_incomplete"));
    const unknown = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: services({ malware: {}, published: {}, missing: ["good"] }).fetchImpl, now: NOW });
    assert.equal(unknown.state, "completed");
    assert.deepEqual(unknown.signals.unknown_release_date, [{ name: "good", version: "1.0.0" }]);
  } finally { await removePrivateTempDir(root); }
  const mismatch = await releaseAges({ packages: [{ name: "a", version: "1.0.0" }], now: NOW, fetchImpl: async () => json({ versionKey: { name: "b", version: "1.0.0" }, publishedAt: "2026-11-30T00:00:00Z" }) });
  assert.equal(mismatch.failed, 1);
});

test("GuardDog scans direct dependencies only, at the pinned version, and corroborates known malware", async () => {
  const root = await workspace();
  try {
    const scans = [];
    const runner = async ({ args, cwd, env }) => {
      assert.notEqual(cwd, root);
      assert.equal(env.HOME, cwd);
      if (args[0] === "--version") return { exitCode: 0, stdout: GUARDDOG_PIN.version + "\n" };
      scans.push(args);
      const [, , name, , version] = args;
      return { exitCode: 0, stdout: guarddogReport(name, version, name === "fresh" ? "high_risk" : "low", { typosquatting: null, "threat-npm-preinstall-script": { "package.json": "hit" }, "capability-network-outbound": {} }) };
    };
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, guarddog: true, fetchImpl: services({ malware: { fresh: "MAL-2026-9" } }).fetchImpl, runner, now: NOW });
    assert.deepEqual(scans.map((args) => args[2]).sort(), ["fresh", "good"]);
    assert.ok(scans.every((args) => args.join(" ") === `npm scan ${args[2]} --version 1.0.0 --output-format json`));
    assert.equal(result.state, "completed");
    const suspicious = result.findings.find((item) => item.kind === "suspicious_code");
    assert.deepEqual([suspicious.package, suspicious.rule_id, suspicious.severity, suspicious.corroborated], ["fresh", "guarddog:high_risk", "ERROR", true]);
    assert.deepEqual(suspicious.rules, ["threat-npm-preinstall-script"]);
    assert.deepEqual(result.signals.guarddog_low.map((item) => item.name), ["good"]);
    assert.deepEqual(result.provenance.guarddog, { version: GUARDDOG_PIN.version, direct_dependencies: 2, scanned: 2 });
    assert.ok(result.provenance.network_destinations.includes("registry.npmjs.org"));
  } finally { await removePrivateTempDir(root); }
});

test("a missing or different GuardDog version runs no scan and leaves the check incomplete", async () => {
  for (const stdout of ["3.1.0\n", ""]) {
    const scans = [];
    const outcome = await scanWithGuarddog({ packages: [{ name: "good", version: "1.0.0" }], runner: async ({ args }) => { scans.push(args); return { exitCode: stdout ? 0 : 127, stdout }; } });
    assert.equal(scans.length, 1);
    assert.equal(outcome.scanned, 0);
    assert.equal(outcome.errors[0].code, "guarddog_unavailable");
  }
});

test("GuardDog reports about another package, with errors, or from a failed run are rejected", async () => {
  const item = { name: "good", version: "1.0.0" };
  assert.throws(() => parseGuarddogReport(JSON.parse(guarddogReport("other", "1.0.0", "low")), item));
  assert.throws(() => parseGuarddogReport({ ...JSON.parse(guarddogReport("good", "1.0.0", "low")), errors: { rule: "boom" } }, item));
  assert.throws(() => parseGuarddogReport(JSON.parse(guarddogReport("good", "1.0.0", "unheard_of")), item));
  const outcome = await scanWithGuarddog({ packages: [item, { name: "-rf", version: "1.0.0" }], runner: async ({ args }) => args[0] === "--version" ? { exitCode: 0, stdout: GUARDDOG_PIN.version } : { exitCode: 2, stdout: "" } });
  assert.equal(outcome.scanned, 0);
  assert.equal(outcome.errors.filter((error) => error.code === "guarddog_incomplete").length, 2);
});

test("the check beside a code check is stored as its own run; no lockfile means not run", async () => {
  const root = await workspace();
  const empty = await createPrivateTempDir();
  try {
    const summary = await checkMaliciousPackagesForCheck({ workspaceRoot: root, networkAllowed: true, fetchImpl: services().fetchImpl, now: NOW });
    assert.equal(summary.stored, true);
    assert.equal(summary.verdict, "findings");
    assert.deepEqual(summary.sources, ["osv_malicious_packages", "release_age"]);
    assert.equal((await readRun(root, summary.run_id)).scope.kind, "malicious_packages");
    const none = await checkMaliciousPackagesForCheck({ workspaceRoot: empty, networkAllowed: true, fetchImpl: async () => { throw new Error("must not be called"); } });
    assert.equal(none.state, "not_run");
    assert.equal(none.verdict, "unknown");
  } finally { await removePrivateTempDir(root); await removePrivateTempDir(empty); }
});
