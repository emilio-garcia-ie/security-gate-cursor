import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { auditDependencies, dependencyAuditExitCode } from "../src/dependency-audit.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";

test("dependency auditing preserves findings when another requested auditor fails", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "package.json"), "{}");
    await fs.writeFile(path.join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{},"node_modules/alpha":{"version":"1.2.3"}}}');
    await fs.writeFile(path.join(root, "requirements.txt"), "requests==2.0.0");
    const report = await auditDependencies({ workspaceRoot: root, networkAllowed: true, runner: async ({ command }) => command === "npm" ? { exitCode: 1, stdout: JSON.stringify({ auditReportVersion: 2, vulnerabilities: { alpha: { name: "alpha", severity: "high", via: ["fixture"], nodes: ["node_modules/alpha"] } }, metadata: { dependencies: { total: 1 }, vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0, total: 1 } } }), stderr: "" } : { exitCode: null, stdout: "", stderr: "missing tool" } });
    assert.equal(report.state, "partial");
    assert.equal(report.verdict, "unknown");
    assert.equal(report.findings.length, 1);
    assert.equal(dependencyAuditExitCode(report), 2);
  } finally { await removePrivateTempDir(root); }
});

test("no supported manifest is not reported as a clean audit", async () => {
  const root = await createPrivateTempDir();
  try {
    const report = await auditDependencies({ workspaceRoot: root, runner: async () => { throw new Error("must not run"); } });
    assert.equal(report.state, "not_run");
    assert.equal(report.verdict, "unknown");
    assert.equal(dependencyAuditExitCode(report), 2);
  } finally { await removePrivateTempDir(root); }
});

test("the audit beside a check is a separate stored result and sends nothing without consent", async () => {
  const { auditDependenciesForCheck, combinedExitCode } = await import("../src/dependency-audit.mjs");
  const { readRun } = await import("../src/runs.mjs");
  const nodeFs = await import("node:fs/promises");
  const nodePath = await import("node:path");
  const { createPrivateTempDir, removePrivateTempDir } = await import("../src/paths.mjs");
  const root = await createPrivateTempDir();
  try {
    let calls = 0;
    const runner = async () => { calls++; return { exitCode: 0, stdout: "{}", stderr: "" }; };
    const empty = await auditDependenciesForCheck({ workspaceRoot: root, networkAllowed: true, runner });
    assert.equal(empty.state, "not_run");
    await nodeFs.writeFile(nodePath.join(root, "package.json"), "{}");
    const blocked = await auditDependenciesForCheck({ workspaceRoot: root, runner });
    assert.equal(blocked.state, "blocked");
    assert.equal(blocked.verdict, "unknown");
    assert.equal(blocked.network_authorized, false);
    assert.deepEqual(blocked.network_destinations, []);
    assert.equal(calls, 0);
    assert.equal(blocked.stored, true);
    assert.equal((await readRun(root, blocked.run_id)).scope.kind, "dependencies");
    const incomplete = await auditDependenciesForCheck({ workspaceRoot: root, networkAllowed: true, runner });
    assert.equal(incomplete.state, "partial");
    assert.equal(incomplete.verdict, "unknown");
    const clean = { state: "completed", verdict: "pass" };
    assert.equal(combinedExitCode(clean, undefined), 0);
    assert.equal(combinedExitCode(clean, empty), 0);
    assert.equal(combinedExitCode(clean, blocked), 2);
    assert.equal(combinedExitCode(clean, { state: "completed", verdict: "findings" }), 1);
    assert.equal(combinedExitCode({ state: "partial", verdict: "unknown" }, { state: "completed", verdict: "pass" }), 2);
  } finally { await removePrivateTempDir(root); }
});

test("npm workspace members and their links are local, not unsupported packages", async () => {
  const { parseNpmPackageLock } = await import("../src/intelligence.mjs");
  const base = { name: "root", lockfileVersion: 3, packages: {
    "": { name: "root", workspaces: ["packages/*"], dependencies: { leftpad: "1.0.0" } },
    "packages/core": { name: "@x/core", version: "1.0.0" },
    "node_modules/@x/core": { resolved: "packages/core", link: true },
    "node_modules/leftpad": { version: "1.0.0", resolved: "https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz" } } };
  const lock = parseNpmPackageLock(base);
  assert.equal(lock.state, "completed");
  assert.equal(lock.packages.length, 1);
  assert.equal(lock.local.length, 2);
  const stray = structuredClone(base);
  stray.packages["node_modules/evil"] = { resolved: "../outside", link: true };
  assert.equal(parseNpmPackageLock(stray).state, "partial");
  const remote = structuredClone(base);
  remote.packages["packages/core"].resolved = "https://example.com/x.tgz";
  assert.equal(parseNpmPackageLock(remote).state, "partial");
});
