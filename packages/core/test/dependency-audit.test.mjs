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
