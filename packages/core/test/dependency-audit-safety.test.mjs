import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { auditDependencies, parseAuditOutput } from "../src/dependency-audit.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { runCommand } from "../src/execution.mjs";

async function workspace(use, files = { "package.json": "{}", "package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/alpha":{"version":"1.2.3"}}}' }) {
  const root = await createPrivateTempDir();
  try {
    for (const [file, text] of Object.entries(files)) await fs.writeFile(path.join(root, file), text);
    await use(root);
  } finally { await removePrivateTempDir(root); }
}
function npmOutput(count = 0) {
  return { auditReportVersion: 2, vulnerabilities: count ? { alpha: { name: "alpha", severity: "high", via: [{ source: 1, name: "alpha", title: "Fixture finding", url: "https://example.invalid/advisory" }], nodes: ["node_modules/alpha"] } } : {}, metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: count, critical: 0, total: count }, dependencies: { total: 1 } } };
}
test("auditors reject schema-less JSON and exit/finding contradictions", async () => workspace(async (root) => {
  for (const [payload, exitCode] of [[{}, 0], [[], 0], [{ error: "offline" }, 0], [npmOutput(), 1], [npmOutput(1), 0], [{ ...npmOutput(), auditReportVersion: 99 }, 0]]) {
    const result = await auditDependencies({ workspaceRoot: root, networkAllowed: true, runner: async () => ({ exitCode, stdout: JSON.stringify(payload) }) });
    assert.equal(result.verdict, "unknown", JSON.stringify(payload));
  }
}));

test("npm totals are counted once and successful evidence has a normalized result", async () => workspace(async (root) => {
  const result = await auditDependencies({ workspaceRoot: root, networkAllowed: true, runner: async () => ({ exitCode: 1, stdout: JSON.stringify(npmOutput(1)) }) });
  assert.equal(result.verdict, "findings");
  assert.equal(result.findings.length, 1);
  assert.equal(typeof result.run_id, "string");
  assert.equal(result.scope.kind, "dependencies");
  assert.equal(JSON.stringify(result).includes(root), false);
}));

test("dependency audit requires network consent before invoking any auditor", async () => workspace(async (root) => {
  for (const networkAllowed of [undefined, false, "true"]) {
    let calls = 0;
    const result = await auditDependencies({ workspaceRoot: root, networkAllowed, runner: async () => { calls++; return { exitCode: 0, stdout: JSON.stringify(npmOutput()) }; } });
    assert.equal(calls, 0);
    assert.equal(result.state, "blocked");
  }
}));

test("a manifest without a lock is requested but incomplete coverage", async () => workspace(async (root) => {
  const result = await auditDependencies({ workspaceRoot: root, networkAllowed: true, runner: async () => { assert.fail("no lock"); } });
  assert.equal(result.state, "partial");
  assert.equal(result.coverage.requested, 1);
}, { "package.json": "{}" }));

test("pip-audit is scoped to pinned requirements and parses its object JSON format", async () => workspace(async (root) => {
  const result = await auditDependencies({ workspaceRoot: root, networkAllowed: true, runner: async ({ command, args }) => {
    assert.equal(command, "pip-audit");
    assert.ok(args.includes("--disable-pip"));
    assert.ok(args.includes("--no-deps"));
    assert.ok(args.includes("--requirement"));
    return { exitCode: 1, stdout: JSON.stringify({ dependencies: [{ name: "requests", version: "2.0.0", vulns: [{ id: "PYSEC-fixture", fix_versions: ["2.1.0"] }] }], fixes: [] }) };
  } });
  assert.equal(result.verdict, "findings");
  assert.equal(result.findings.length, 1);
}, { "requirements.txt": "requests==2.0.0\n" }));

test("unsafe requirements and pyproject-only projects are explicitly unavailable", async () => {
  for (const files of [{ "requirements.txt": "-r /tmp/outside.txt\n" }, { "requirements.txt": "requests>=2\n" }, { "pyproject.toml": "[project]\nname='demo'\n" }]) {
    await workspace(async (root) => {
      let calls = 0;
      const result = await auditDependencies({ workspaceRoot: root, networkAllowed: true, runner: async () => { calls++; throw new Error("unexpected execution"); } });
      assert.equal(result.state, "partial");
      assert.equal(calls, 0);
    }, files);
  }
});

test("Python skips preserve findings and never count as complete", () => {
  const parsed = parseAuditOutput("pip", { dependencies: [{ name: "unavailable", skip_reason: "private package" }, { name: "requests", version: "2.0", vulns: [{ id: "PYSEC-fixture", fix_versions: [] }] }], fixes: [] });
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.errors.length, 1);
  for (const payload of [{}, { dependencies: [{}], fixes: [] }, { dependencies: [{ name: "alpha", version: "1", vulns: null }], fixes: [] }]) assert.throws(() => parseAuditOutput("pip", payload));
});

test("RustSec counts, timestamps, filters and warning shapes are validated", () => {
  const clean = { vulnerabilities: { found: false, count: 0, list: [] }, lockfile: { "dependency-count": 1 }, database: { "advisory-count": 1, "last-commit": "fixture", "last-updated": new Date().toISOString() }, settings: { ignore: [] }, warnings: {} };
  assert.equal(parseAuditOutput("cargo", clean).errors.length, 0);
  assert.throws(() => parseAuditOutput("cargo", { ...clean, vulnerabilities: { found: false, count: 1, list: [] } }));
  assert.throws(() => parseAuditOutput("cargo", { ...clean, warnings: { unmaintained: null } }));
  assert.equal(parseAuditOutput("cargo", { ...clean, database: { ...clean.database, "last-updated": "invalid" } }).errors.length, 1);
  assert.equal(parseAuditOutput("cargo", { ...clean, settings: { ignore: ["RUSTSEC-fixture"] } }).errors.length, 1);
});

test("audits cannot write through an escaping report parent symlink", async () => workspace(async (root) => {
  const outside = await createPrivateTempDir();
  try {
    await fs.symlink(outside, path.join(root, ".security-gate"));
    await assert.rejects(() => auditDependencies({ workspaceRoot: root, outputPath: path.join(root, ".security-gate/reports/audit.json") }));
    assert.deepEqual(await fs.readdir(outside), []);
  } finally { await removePrivateTempDir(outside); }
}));

test("audit JSON is parsed before redaction and unused raw diagnostic fields never enter reports", async () => workspace(async (root) => {
  const payload = npmOutput();
  payload.metadata.diagnostic = 'token="private-audit-fixture"';
  const result = await auditDependencies({ workspaceRoot: root, networkAllowed: true,
    runner: () => runCommand({ command: process.execPath, args: ["-e", `process.stdout.write(${JSON.stringify(JSON.stringify(payload))})`] }) });
  assert.equal(result.verdict, "pass");
  assert.doesNotMatch(JSON.stringify(result), /private-audit-fixture/);
}));
