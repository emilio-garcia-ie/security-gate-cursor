import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { checkMaliciousPackages, checkMaliciousPackagesForCheck, knownMalware, parseGuarddogReport, releaseAges, scanWithGuarddog, GUARDDOG_PIN } from "../src/malicious-packages.mjs";
import { parseCargoLock, parseRequirements } from "../src/package-inputs.mjs";
import { queryOsv, queryOsvNpm } from "../src/intelligence.mjs";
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
  const calls = [], osvQueries = [];
  const fetchImpl = async (url, options = {}) => {
    calls.push(String(url));
    const address = new URL(url);
    if (address.hostname === "api.osv.dev" && address.pathname === "/v1/querybatch") {
      const { queries } = JSON.parse(options.body);
      for (const query of queries) osvQueries.push(query.package.ecosystem + ":" + query.package.name + "@" + query.version);
      return json({ results: queries.map((query) => malware[query.package.name] ? { vulns: [{ id: malware[query.package.name], modified: "2026-11-01T00:00:00Z" }] } : {}) });
    }
    if (address.hostname === "api.osv.dev") {
      const id = decodeURIComponent(address.pathname.split("/").pop());
      return json({ id, modified: "2026-11-01T00:00:00Z", summary: "Malicious code in evil (npm)", ...(withdrawn ? { withdrawn: "2026-11-02T00:00:00Z" } : {}) });
    }
    if (address.hostname === "api.deps.dev") {
      if (failAges) return json({}, 500);
      const [, , , system, , name, , version] = address.pathname.split("/").map(decodeURIComponent);
      if (missing.includes(name)) return json({}, 404);
      return json({ versionKey: { system: system.toUpperCase(), name, version }, publishedAt: published[name] ?? "2024-01-01T00:00:00Z" });
    }
    throw new Error("Unexpected destination " + address.hostname);
  };
  return { fetchImpl, calls, osvQueries };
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
    assert.deepEqual(unknown.signals.unknown_release_date, [{ name: "good", version: "1.0.0", ecosystem: "npm" }]);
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

// --- Python (PyPI) and Rust (crates.io) ---

const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";
const cargoPackage = (name, version, source, dependencies = []) => ["[[package]]", `name = "${name}"`, `version = "${version}"`,
  ...(source ? [`source = "${source}"`, `checksum = "${"a".repeat(64)}"`] : []),
  ...(dependencies.length ? ["dependencies = [", ...dependencies.map((item) => ` "${item}",`), "]"] : []), ""].join("\n");
const cargoLock = (...packages) => ["# This file is automatically @generated by Cargo.", "# It is not intended for manual editing.", "version = 3", "", ...packages].join("\n");
async function project(files) {
  const root = await createPrivateTempDir();
  for (const [name, content] of Object.entries(files)) await fs.writeFile(path.join(root, name), content);
  return root;
}

test("a pinned PyPI package with a malware report is a known_malware finding at its requirements.txt line", async () => {
  const root = await project({ "requirements.txt": "# pinned\nrequests==2.31.0\n\nEvil_Pkg==1.0\n" });
  try {
    const { fetchImpl, calls, osvQueries } = services({ malware: { "evil-pkg": "MAL-2026-7" }, published: {} });
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl, now: NOW });
    assert.equal(result.state, "completed");
    assert.equal(result.verdict, "findings");
    assert.equal(result.findings.length, 1);
    const [found] = result.findings;
    assert.deepEqual([found.kind, found.ecosystem, found.package, found.version, found.rule_id, found.severity, found.path, found.line],
      ["known_malware", "pypi", "evil-pkg", "1.0", "MAL-2026-7", "CRITICAL", "requirements.txt", 4]);
    assert.deepEqual(osvQueries.sort(), ["PyPI:evil-pkg@1.0", "PyPI:requests@2.31.0"]);
    assert.ok(calls.some((url) => url === "https://api.deps.dev/v3/systems/pypi/packages/requests/versions/2.31.0"));
    assert.deepEqual(result.scope.ecosystems, ["pypi"]);
    assert.deepEqual(result.scope.inputs, [{ ecosystem: "pypi", path: "requirements.txt", input_state: "completed", requested: 2, checked: 2, skipped: 0 }]);
    assert.deepEqual(result.coverage, { requested: 2, scanned: 2, skipped: 0, errors: 0 });
    assert.match(result.limitations.join(" "), /exact pins in requirements\.txt/);
  } finally { await removePrivateTempDir(root); }
});

test("a Cargo.lock project completes; registry crates are checked and the project's own crate is not", async () => {
  const root = await project({ "Cargo.toml": "[package]\nname = \"app\"\n", "Cargo.lock": cargoLock(
    cargoPackage("app", "0.1.0", null, ["serde", "newcrate 0.2.0"]), cargoPackage("serde", "1.0.200", CRATES_IO, ["serde_derive"]),
    cargoPackage("serde_derive", "1.0.200", CRATES_IO), cargoPackage("newcrate", "0.2.0", "sparse+https://index.crates.io/")) });
  try {
    const { fetchImpl, calls, osvQueries } = services({ malware: {}, published: { newcrate: "2026-11-30T00:00:00Z" } });
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl, now: NOW });
    assert.equal(result.state, "completed");
    assert.equal(result.verdict, "pass");
    assert.deepEqual(osvQueries.sort(), ["crates.io:newcrate@0.2.0", "crates.io:serde@1.0.200", "crates.io:serde_derive@1.0.200"]);
    assert.ok(calls.some((url) => url === "https://api.deps.dev/v3/systems/cargo/packages/serde/versions/1.0.200"));
    assert.deepEqual(result.signals.recent_releases.map((item) => [item.ecosystem, item.name, item.age_days, item.direct]), [["cargo", "newcrate", 1, true]]);
    assert.deepEqual(result.scope.inputs, [{ ecosystem: "cargo", path: "Cargo.lock", input_state: "completed", requested: 3, checked: 3, skipped: 0 }]);
    const malicious = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: services({ malware: { serde_derive: "MAL-2026-8" }, published: {} }).fetchImpl, now: NOW });
    assert.deepEqual([malicious.findings[0].ecosystem, malicious.findings[0].package, malicious.findings[0].path, malicious.findings[0].kind], ["cargo", "serde_derive", "Cargo.lock", "known_malware"]);
  } finally { await removePrivateTempDir(root); }
});

test("an unpinned requirements.txt is partial: pinned lines are still checked, the rest are named by line", async () => {
  const root = await project({ "requirements.txt": "requests==2.31.0\nflask>=2.0\n-r other.txt\nhttps://user:secret@example.com/pkg.whl\n" });
  try {
    const { fetchImpl, osvQueries } = services({ malware: {}, published: {} });
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl, now: NOW });
    assert.equal(result.state, "partial");
    assert.equal(result.verdict, "unknown");
    assert.deepEqual(osvQueries, ["PyPI:requests@2.31.0"]);
    const omitted = result.errors.find((error) => error.code === "packages_omitted");
    assert.deepEqual([omitted.ecosystem, omitted.path, omitted.lines], ["pypi", "requirements.txt", [2, 3, 4]]);
    assert.deepEqual(result.coverage, { requested: 4, scanned: 1, skipped: 3, errors: 1 });
    assert.doesNotMatch(JSON.stringify(result), /secret/);
  } finally { await removePrivateTempDir(root); }
});

test("inputs that cannot be read exactly are partial and send nothing: pyproject only, Cargo.toml only, a malformed lock", async () => {
  const never = async () => { throw new Error("must not be called"); };
  for (const [files, pattern] of [
    [{ "pyproject.toml": "[project]\nname = \"app\"\ndependencies = [\"requests\"]\n" }, /pyproject\.toml was found without a requirements\.txt/],
    [{ "Cargo.toml": "[package]\nname = \"app\"\n" }, /Cargo\.toml was found without a Cargo\.lock/],
    [{ "Cargo.lock": "version = 3\n\n[[package]]\nname = \"serde\"\nversion = [1]\n" }, /Cargo\.lock is malformed/],
    [{ "requirements.txt": "flask\n" }, /not exact pins/]]) {
    const root = await project(files);
    try {
      const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: never });
      assert.equal(result.state, "partial");
      assert.equal(result.verdict, "unknown");
      assert.match(result.errors[0].message, pattern);
      assert.deepEqual(result.provenance.network_destinations, []);
    } finally { await removePrivateTempDir(root); }
  }
});

test("nothing is sent for Python or Rust without network consent", async () => {
  const root = await project({ "requirements.txt": "requests==2.31.0\n", "Cargo.lock": cargoLock(cargoPackage("serde", "1.0.200", CRATES_IO)) });
  try {
    const { fetchImpl, calls } = services();
    let ran = 0;
    const result = await checkMaliciousPackages({ workspaceRoot: root, fetchImpl, guarddog: true, runner: async () => { ran++; return { exitCode: 0, stdout: "" }; } });
    assert.equal(result.state, "blocked");
    assert.equal(result.verdict, "unknown");
    assert.deepEqual(result.scope.ecosystems, ["pypi", "cargo"]);
    assert.deepEqual(result.provenance.network_destinations, []);
    assert.equal(calls.length, 0);
    assert.equal(ran, 0);
    assert.match(result.limitations[0], /pypi\.org/);
    assert.doesNotMatch(result.limitations[0], /registry\.npmjs\.org/);
  } finally { await removePrivateTempDir(root); }
});

test("every ecosystem present is checked; GuardDog scans npm and PyPI and says it cannot scan Rust", async () => {
  const root = await workspace();
  await fs.writeFile(path.join(root, "requirements.txt"), "requests==2.31.0\n");
  await fs.writeFile(path.join(root, "Cargo.lock"), cargoLock(cargoPackage("app", "0.1.0", null, ["serde"]), cargoPackage("serde", "1.0.200", CRATES_IO)));
  try {
    const scans = [];
    const runner = async ({ args }) => {
      if (args[0] === "--version") return { exitCode: 0, stdout: GUARDDOG_PIN.version + "\n" };
      scans.push(args.join(" "));
      return { exitCode: 0, stdout: guarddogReport(args[2], args[4], args[2] === "requests" ? "suspicious" : "no_risks_detected") };
    };
    const { fetchImpl, osvQueries } = services({ malware: { requests: "MAL-2026-3" }, published: {} });
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, guarddog: true, fetchImpl, runner, now: NOW });
    assert.equal(result.state, "completed");
    assert.deepEqual(result.scope.ecosystems, ["npm", "pypi", "cargo"]);
    assert.deepEqual(result.scope.inputs.map((item) => [item.ecosystem, item.path, item.requested, item.checked]), [["npm", "package-lock.json", 3, 3], ["pypi", "requirements.txt", 1, 1], ["cargo", "Cargo.lock", 1, 1]]);
    assert.equal(osvQueries.length, 5);
    assert.deepEqual(scans.sort(), ["npm scan fresh --version 1.0.0 --output-format json", "npm scan good --version 1.0.0 --output-format json", "pypi scan requests --version 2.31.0 --output-format json"]);
    const suspicious = result.findings.find((item) => item.kind === "suspicious_code");
    assert.deepEqual([suspicious.ecosystem, suspicious.package, suspicious.path, suspicious.severity, suspicious.corroborated], ["pypi", "requests", "requirements.txt", "WARNING", true]);
    assert.deepEqual(result.provenance.network_destinations, ["api.osv.dev", "api.deps.dev", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org"]);
    assert.match(result.limitations.join(" "), /GuardDog has no Rust support/);
    assert.deepEqual(result.coverage, { requested: 5, scanned: 5, skipped: 0, errors: 0 });
  } finally { await removePrivateTempDir(root); }
});

test("a declared npm project without a lockfile is disclosed when another ecosystem is checked", async () => {
  const root = await project({ "package.json": "{}", "requirements.txt": "requests==2.31.0\n" });
  try {
    const result = await checkMaliciousPackages({ workspaceRoot: root, networkAllowed: true, fetchImpl: services({ malware: {}, published: {} }).fetchImpl, now: NOW });
    assert.equal(result.state, "partial");
    assert.deepEqual(result.errors.map((error) => [error.code, error.ecosystem]), [["input_unsupported", "npm"]]);
  } finally { await removePrivateTempDir(root); }
});

test("the requirements and Cargo.lock parsers accept only what they fully understand", () => {
  const pins = parseRequirements("﻿A.b_c==1.0\r\na-b-c==1.0\n  # note\nx==1.0 # inline\ny==1.*\nz[extra]==1.0\nw==1.0; python_version < '3'\n--hash=sha256:abc\n");
  assert.equal(pins.state, "partial");
  assert.deepEqual(pins.packages.map((item) => [item.name, item.version, item.line, item.direct]), [["a-b-c", "1.0", 1, true]]);
  assert.deepEqual(pins.skipped.map((item) => item.line), [4, 5, 6, 7, 8]);
  assert.equal(parseRequirements("# only comments\n").state, "not_run");

  const lock = parseCargoLock(cargoLock(cargoPackage("app", "0.1.0", null, ["serde 1.0.200 (" + CRATES_IO + ")", "local-helper"]), cargoPackage("local-helper", "0.1.0"),
    cargoPackage("serde", "1.0.200", CRATES_IO), cargoPackage("serde", "0.9.0", CRATES_IO), cargoPackage("forked", "0.3.0", "git+https://example.com/forked?rev=abc#abc"),
    cargoPackage("private", "1.0.0", "registry+https://registry.example.com/index")) + "\n[metadata]\n\"checksum serde 1.0.200 (x)\" = \"abc\"\n");
  assert.equal(lock.state, "partial");
  assert.deepEqual(lock.packages.map((item) => [item.name, item.version, item.direct]), [["serde", "0.9.0", false], ["serde", "1.0.200", true]]);
  assert.deepEqual(lock.skipped.map((item) => item.reason), ["git_source", "unsupported_registry"]);
  assert.deepEqual(lock.local.map((item) => item.name), ["app", "local-helper"]);
  for (const bad of ["", "version = 9\n\n" + cargoPackage("serde", "1.0.0", CRATES_IO), "[[package]]\nname = \"a\"\nname = \"b\"\nversion = \"1.0.0\"\n", "[[package]]\nname = \"a\"\n",
    "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\n \"b\",\n", "[[package]]\nname = 'a'\nversion = \"1.0.0\"\n", "name = \"a\"\n"]) assert.equal(parseCargoLock(bad).state, "blocked");
});

test("OSV queries name the ecosystem and reject identities that are not exact for it", async () => {
  const { fetchImpl, osvQueries } = services({ malware: {} });
  assert.equal((await queryOsv({ ecosystem: "PyPI", packages: [{ name: "requests", version: "2.31.0.post1" }], networkAllowed: true, fetchImpl })).state, "completed");
  assert.equal((await queryOsvNpm({ packages: [{ name: "@scope/pkg", version: "1.0.0" }], networkAllowed: true, fetchImpl })).state, "completed");
  assert.deepEqual(osvQueries, ["PyPI:requests@2.31.0.post1", "npm:@scope/pkg@1.0.0"]);
  await assert.rejects(queryOsv({ ecosystem: "Maven", packages: [], networkAllowed: true, fetchImpl }), /Unsupported OSV ecosystem/);
  await assert.rejects(queryOsv({ ecosystem: "PyPI", packages: [{ name: "Requests", version: ">=2" }], networkAllowed: true, fetchImpl }), /exact PyPI identities/);
  await assert.rejects(queryOsv({ ecosystem: "crates.io", packages: [{ name: "serde", version: "1.0" }], networkAllowed: true, fetchImpl }), /exact crates\.io identities/);
  await assert.rejects(queryOsvNpm({ packages: [{ name: "a", version: "1.0" }], networkAllowed: true, fetchImpl }), /exact npm identities/);
  assert.equal((await queryOsv({ ecosystem: "PyPI", packages: [{ name: "requests", version: "2.31.0" }], fetchImpl })).state, "blocked");
  await assert.rejects(releaseAges({ packages: [], system: "maven" }), /Unsupported release-date system/);
  const wrongSystem = await releaseAges({ packages: [{ name: "a", version: "1.0.0" }], system: "pypi", now: NOW, fetchImpl: async () => json({ versionKey: { system: "NPM", name: "a", version: "1.0.0" }, publishedAt: "2026-11-30T00:00:00Z" }) });
  assert.equal(wrongSystem.failed, 1);
});
