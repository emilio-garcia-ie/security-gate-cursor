import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanWithSemgrep, rulesetExtensions } from "../src/semgrep.mjs";
import { checkWorkspace } from "../src/workflow.mjs";
import { createResult } from "../src/results.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { runCommand } from "../src/execution.mjs";

const finding = { check_id: "fixture.rule", path: "app.js", start: { line: 1 }, extra: { message: "Fixture finding", severity: "WARNING" } };
const payload = (scanned = ["app.js"], results = []) => ({ results, errors: [], paths: { scanned } });
// The bundled ruleset reads every file, so these tests use a code-only ruleset to exercise "not applicable".
const CODE_ONLY_RULES = fileURLToPath(new URL("./fixtures/code-only-rules.yml", import.meta.url));
async function scan(output, exitCode = 0, requestedPaths = ["app.js"]) {
  return scanWithSemgrep({ runId: "coverage-fixture", root: "/private/tmp", requestedPaths, config: CODE_ONLY_RULES,
    runner: async () => ({ exitCode, stdout: JSON.stringify(output), stderr: "" }) });
}

for (const [name, output, exitCode] of [
  ["missing coverage", { results: [], errors: [] }, 0],
  ["zero coverage", payload([]), 0],
  ["inconsistent findings exit", payload(), 1],
  ["inconsistent clean exit", payload(["app.js"], [finding]), 0],
  ["malformed finding", payload(["app.js"], [null]), 1],
  ["out-of-scope coverage", payload(["outside.js"]), 0],
  ["skipped rules", { ...payload(), skipped_rules: [{}] }, 0]
]) {
  test(`Semgrep never passes ${name}`, async () => {
    const result = await scan(output, exitCode);
    assert.equal(result.verdict, "unknown");
    assert.notEqual(result.state, "completed");
  });
}

test("Semgrep accepts complete clean and finding evidence", async () => {
  assert.equal((await scan(payload())).verdict, "pass");
  assert.equal((await scan(payload(["app.js"], [finding]), 1)).verdict, "findings");
});

test("Semgrep preserves findings but counts only engine-confirmed coverage", async () => {
  const result = await scan(payload(["app.js"], [finding]), 1, ["app.js", "other.js"]);
  assert.equal(result.verdict, "unknown");
  assert.equal(result.findings.length, 1);
  assert.equal(result.coverage.requested, 2);
  assert.equal(result.coverage.scanned, 1);
  assert.equal(result.coverage.skipped, 1);
});

test("scope preparation omissions remain visible for binary-only and mixed workspaces", async () => {
  const root = await createPrivateTempDir();
  let calls = 0;
  const scanner = async ({ runId, requestedPaths }) => {
    calls++;
    return createResult({ runId, state: "completed", coverage: { requested: requestedPaths.length, scanned: requestedPaths.length } });
  };
  try {
    await fs.writeFile(path.join(root, "binary.bin"), Buffer.from([1, 0, 2]));
    const binary = await checkWorkspace({ workspaceRoot: root, scope: "workspace", scanner });
    assert.equal(calls, 0);
    assert.equal(binary.state, "partial");
    assert.equal(binary.verdict, "unknown");
    assert.equal(binary.coverage.requested, 1);
    assert.equal(binary.coverage.skipped, 1);
    await fs.writeFile(path.join(root, "app.js"), "const safe = true;\n");
    const mixed = await checkWorkspace({ workspaceRoot: root, scope: "workspace", scanner });
    assert.equal(calls, 1);
    assert.equal(mixed.state, "partial");
    assert.equal(mixed.verdict, "unknown");
    assert.equal(mixed.coverage.requested, 2);
    assert.equal(mixed.coverage.scanned, 1);
    assert.equal(mixed.coverage.skipped, 1);
  } finally {
    await removePrivateTempDir(root);
  }
});

test("scanner parses structured bytes before redacting extracted messages and never returns raw source lines", async () => {
  const root = await createPrivateTempDir();
  try {
    const output = payload(["app.js"], [{ ...finding, extra: { ...finding.extra,
      lines: 'password = "private-fixture-value"', message: "Inspect token=fixture-token" } }]);
    const result = await scanWithSemgrep({ runId: "raw-json", root, requestedPaths: ["app.js"],
      runner: () => runCommand({ command: process.execPath, args: ["-e", `process.stdout.write(${JSON.stringify(JSON.stringify(output))});process.exitCode=1;`] }) });
    assert.equal(result.state, "completed");
    assert.equal(result.verdict, "findings");
    assert.match(result.findings[0].message, /REDACTED/);
    assert.doesNotMatch(JSON.stringify(result), /private-fixture-value|fixture-token/);
  } finally { await removePrivateTempDir(root); }
});

test("files no bundled rule applies to are disclosed as not applicable, not as failures", async () => {
  const result = await scan(payload(), 0, ["app.js", "README.md", "config.json"]);
  assert.equal(result.state, "completed");
  assert.equal(result.verdict, "pass");
  assert.deepEqual(result.coverage, { requested: 3, scanned: 1, skipped: 0, not_applicable: 2, errors: 0 });
  assert.deepEqual(result.scope.not_applicable_paths, ["README.md", "config.json"]);
  assert.match(result.limitations.join(" "), /2 selected file\(s\) are in no language/);
});

test("an unscanned code file is still a failure even beside not-applicable files", async () => {
  const result = await scan(payload(), 0, ["app.js", "other.mjs", "README.md"]);
  assert.equal(result.state, "partial");
  assert.equal(result.verdict, "unknown");
  assert.deepEqual(result.coverage, { requested: 3, scanned: 1, skipped: 1, not_applicable: 1, errors: 1 });
});

test("a selection with nothing the rules cover is not run, never a pass", async () => {
  const result = await scan(payload([]), 0, ["README.md", "notes.txt"]);
  assert.equal(result.state, "not_run");
  assert.equal(result.verdict, "unknown");
  assert.equal(result.coverage.not_applicable, 2);
  assert.equal(result.errors.length, 0);
});

test("an unscanned extensionless script counts as a failure, a plain extensionless file does not", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "app.js"), "const a = 1;\n");
    await fs.writeFile(path.join(root, "tool"), "#!/usr/bin/env python3\nprint(1)\n");
    await fs.writeFile(path.join(root, "LICENSE"), "Text\n");
    const run = (requestedPaths) => scanWithSemgrep({ runId: "coverage-fixture", root, requestedPaths, config: CODE_ONLY_RULES,
      runner: async () => ({ exitCode: 0, stdout: JSON.stringify(payload()), stderr: "" }) });
    assert.equal((await run(["app.js", "LICENSE"])).verdict, "pass");
    const script = await run(["app.js", "tool"]);
    assert.equal(script.state, "partial");
    assert.equal(script.coverage.skipped, 1);
    assert.equal((await run(["app.js", "missing"])).state, "partial");
  } finally { await removePrivateTempDir(root); }
});

test("a ruleset whose languages cannot be established makes nothing not applicable", () => {
  assert.deepEqual([...rulesetExtensions("rules:\n  - id: a\n    languages: [python]\n")], [".py", ".pyi"]);
  assert.equal(rulesetExtensions("rules:\n  - id: a\n    languages: [generic]\n"), null);
  assert.equal(rulesetExtensions("rules:\n  - id: a\n    languages:\n      - python\n"), null);
  assert.equal(rulesetExtensions("rules:\n  - id: a\n    languages: [python]\n  - id: b\n"), null);
  assert.equal(rulesetExtensions("rules: []\n"), null);
});

test("a completed result cannot claim a pass with nothing scanned", () => {
  assert.throws(() => createResult({ runId: "x", state: "completed", coverage: { requested: 2, scanned: 0, not_applicable: 2 } }));
  assert.throws(() => createResult({ runId: "x", state: "partial", coverage: { requested: 3, scanned: 1, skipped: 1 } }));
});

test("applicability covers the new languages, Dockerfile names and every-file rules", async () => {
  const { rulesetApplicability } = await import("../src/semgrep.mjs");
  const rule = (id, languages, extra = "") => `  - id: ${id}\n    languages: [${languages}]\n${extra}`;
  const code = rulesetApplicability("rules:\n" + rule("a", "go, java") + rule("b", "php") + rule("c", "dockerfile") + rule("d", "yaml"));
  assert.equal(code.all, false);
  assert.deepEqual([...code.extensions].sort(), [".dockerfile", ".go", ".java", ".php", ".yaml", ".yml"]);
  assert.deepEqual([...code.names], ["Dockerfile"]);
  assert.equal(rulesetApplicability("rules:\n" + rule("a", "python") + rule("b", "regex")).all, true);
  assert.equal(rulesetApplicability("rules:\n" + rule("a", "generic")).all, true);
  // A path-limited rule cannot be reasoned about unless another rule already covers every file.
  assert.equal(rulesetApplicability("rules:\n" + rule("a", "yaml", "    paths:\n      include:\n        - x\n")), null);
  assert.equal(rulesetApplicability("rules:\n" + rule("a", "yaml", "    paths:\n      include:\n        - x\n") + rule("b", "regex")).all, true);
  assert.equal(rulesetApplicability("rules:\n" + rule("a", "cobol")), null);
});

test("with an every-file rule an unscanned document is a failure; Dockerfile is code for a Dockerfile rule", async () => {
  const root = await createPrivateTempDir();
  try {
    const everyFile = path.join(root, "every.yml"), docker = path.join(root, "docker.yml");
    await fs.writeFile(everyFile, "rules:\n  - id: a\n    languages: [regex]\n");
    await fs.writeFile(docker, "rules:\n  - id: a\n    languages: [dockerfile]\n");
    const run = (config, requestedPaths, scanned) => scanWithSemgrep({ runId: "coverage-fixture", root, requestedPaths, config,
      runner: async () => ({ exitCode: 0, stdout: JSON.stringify(payload(scanned)), stderr: "" }) });
    const missed = await run(everyFile, ["app.js", "README.md"], ["app.js"]);
    assert.equal(missed.state, "partial");
    assert.deepEqual([missed.coverage.skipped, missed.coverage.not_applicable], [1, 0]);
    assert.equal((await run(everyFile, ["app.js", "README.md"], ["app.js", "README.md"])).verdict, "pass");
    const unscannedDockerfile = await run(docker, ["Dockerfile", "notes.md", "build/x.dockerfile"], ["build/x.dockerfile"]);
    assert.equal(unscannedDockerfile.state, "partial");
    assert.deepEqual([unscannedDockerfile.coverage.skipped, unscannedDockerfile.coverage.not_applicable], [1, 1]);
    // "Dockerfile.dev" is not targeted by the engine's Dockerfile language, so it is not applicable.
    assert.equal((await run(docker, ["Dockerfile", "Dockerfile.dev"], ["Dockerfile"])).verdict, "pass");
  } finally { await removePrivateTempDir(root); }
});

test("a bundled rule id never carries the install path the engine prefixes it with", async () => {
  const prefixed = { ...finding, check_id: "Users.someone.plugins.security-gate.rules.security-gate-js-dynamic-code" };
  const result = await scan(payload(["app.js"], [prefixed]), 1);
  assert.equal(result.findings[0].rule_id, "security-gate-js-dynamic-code");
  assert.equal(result.findings[0].fingerprint, "security-gate-js-dynamic-code:app.js:1");
  assert.equal((await scan(payload(["app.js"], [finding]), 1)).findings[0].rule_id, "fixture.rule");
});
