import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir, resolveWithinRoot } from "../src/paths.mjs";
import { runCommand } from "../src/execution.mjs";
import { ResultContractError, assertResult, createResult } from "../src/results.mjs";
import { materializeStagedScope } from "../src/scope.mjs";
import { runSemgrepCommand, scanWithSemgrep } from "../src/semgrep.mjs";
import { renderHtml, renderMarkdown } from "../src/reports.mjs";
import { checkWorkspace, recheckWorkspace } from "../src/workflow.mjs";
import { readRun } from "../src/runs.mjs";

test("a completed zero-finding result is pass only with complete coverage", () => {
  const result = createResult({ runId: "run-clean", state: "completed", coverage: { requested: 1, scanned: 1 } });
  assert.equal(result.verdict, "pass");
  assert.throws(() => createResult({ runId: "run-bad", state: "completed", coverage: { requested: 1, scanned: 0 } }), ResultContractError);
});

test("partial and failed results are always unknown", () => {
  for (const state of ["partial", "failed", "blocked", "cancelled", "not_run"]) {
    assert.equal(createResult({ runId: `run-${state}`, state, coverage: { requested: 1, skipped: 1 } }).verdict, "unknown");
  }
});

test("result validation rejects a pass with inconsistent evidence", () => {
  assert.throws(() => assertResult({ schema_version: "2", run_id: "x", state: "partial", verdict: "pass", coverage: { requested: 0, scanned: 0, skipped: 0, errors: 0 } }), ResultContractError);
});

test("workspace boundary rejects traversal and symlink escape", async () => {
  const root = await createPrivateTempDir();
  const outside = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "safe.txt"), "safe");
    await fs.symlink(path.join(outside, "outside.txt"), path.join(root, "escape.txt"));
    assert.equal(await resolveWithinRoot(root, "safe.txt"), path.join(await fs.realpath(root), "safe.txt"));
    await assert.rejects(() => resolveWithinRoot(root, "../outside.txt"));
    await assert.rejects(() => resolveWithinRoot(root, "escape.txt"));
  } finally {
    await removePrivateTempDir(root);
    await removePrivateTempDir(outside);
  }
});

test("bounded execution reports cancellation, timeout, overflow, and redacts diagnostics", async () => {
  const timeout = await runCommand({ command: process.execPath, args: ["-e", "setTimeout(()=>{},1000)"], timeoutMs: 20 });
  assert.equal(timeout.timedOut, true);
  const output = await runCommand({ command: process.execPath, args: ["-e", "process.stderr.write('token=super-secret')"] });
  assert.match(output.stderr, /\[REDACTED\]/);
  const overflowing = await runCommand({ command: process.execPath, args: ["-e", "process.stdout.write('x'.repeat(100))"], maxOutputBytes: 20 });
  assert.equal(overflowing.overflowed, true);
});

test("Semgrep gets private runtime state and only inherits certificate configuration", async () => {
  let received;
  await runSemgrepCommand(
    { command: "semgrep", args: ["scan"], env: { SEMGREP_LOG_FILE: "/unsafe.log", CALLER_VALUE: "kept" } },
    {
      environment: { SSL_CERT_FILE: "/trusted/cert.pem", UNRELATED_SECRET: "must-not-leak" },
      runner: async (request) => {
        received = request;
        await fs.writeFile(request.env.SEMGREP_LOG_FILE, "test log");
        return { exitCode: 0, stdout: "", stderr: "" };
      }
    }
  );
  assert.equal(received.env.SSL_CERT_FILE, "/trusted/cert.pem");
  assert.equal(received.env.UNRELATED_SECRET, undefined);
  assert.equal(received.env.CALLER_VALUE, "kept");
  assert.notEqual(received.env.SEMGREP_LOG_FILE, "/unsafe.log");
  assert.match(received.env.SEMGREP_LOG_FILE, /security-gate-semgrep-runtime-/);
  await assert.rejects(() => fs.access(path.dirname(received.env.SEMGREP_LOG_FILE)));
});

test("staged scope materializes exact index bytes, never working-tree bytes", async () => {
  const root = await createPrivateTempDir();
  try {
    await runCommand({ command: "git", args: ["init", root] });
    await runCommand({ command: "git", args: ["-C", root, "config", "user.email", "test@example.invalid"] });
    await runCommand({ command: "git", args: ["-C", root, "config", "user.name", "Test"] });
    await fs.writeFile(path.join(root, "partial.txt"), "staged bytes\n");
    await runCommand({ command: "git", args: ["-C", root, "add", "partial.txt"] });
    await fs.writeFile(path.join(root, "partial.txt"), "working tree bytes\n");
    const scope = await materializeStagedScope(root);
    try {
      assert.equal(scope.state, "ready");
      assert.equal(await fs.readFile(path.join(scope.root, "partial.txt"), "utf8"), "staged bytes\n");
    } finally {
      await scope.cleanup();
    }
  } finally {
    await removePrivateTempDir(root);
  }
});

test("Semgrep only passes after complete, validated output", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "example.js"), "const safe = true;\n");
    const complete = await scanWithSemgrep({
      runId: "semgrep-clean",
      root,
      requestedPaths: ["example.js"],
      runner: async () => ({ exitCode: 0, stdout: JSON.stringify({ results: [], errors: [], paths: { scanned: ["example.js"] } }), stderr: "" })
    });
    assert.equal(complete.verdict, "pass");
    for (const output of ["", "not json", JSON.stringify({ results: [] })]) {
      const result = await scanWithSemgrep({ runId: `bad-${output.length}`, root, requestedPaths: ["example.js"], runner: async () => ({ exitCode: 0, stdout: output, stderr: "" }) });
      assert.equal(result.verdict, "unknown");
      assert.equal(result.state, "failed");
    }
    const partial = await scanWithSemgrep({
      runId: "semgrep-partial",
      root,
      requestedPaths: ["example.js"],
      runner: async () => ({ exitCode: 1, stdout: JSON.stringify({ results: [], errors: [{ type: "ParseError", message: "bad input" }] }), stderr: "" })
    });
    assert.equal(partial.state, "partial");
    assert.equal(partial.verdict, "unknown");
  } finally {
    await removePrivateTempDir(root);
  }
});

test("all local report formats preserve an unknown result and escape finding content", () => {
  const result = createResult({
    runId: "report-partial",
    state: "partial",
    coverage: { requested: 1, scanned: 1, errors: 1 },
    scope: { kind: "changes" },
    findings: [{ severity: "HIGH", rule_id: "demo", path: "src/<script>.js", line: 1, message: "<b>unsafe</b>" }],
    errors: [{ code: "engine", message: "engine failed" }]
  });
  assert.match(renderMarkdown(result), /Verdict:\*\* unknown/);
  assert.match(renderHtml(result), /&lt;b&gt;unsafe&lt;\/b&gt;/);
});

test("guided check and recheck persist scope evidence without broadening an empty scope", async () => {
  const root = await createPrivateTempDir();
  const scanner = async ({ runId, requestedPaths }) => createResult({ runId, state: "completed", coverage: { requested: requestedPaths.length, scanned: requestedPaths.length }, findings: [], provenance: { engine: "fixture" } });
  try {
    await runCommand({ command: "git", args: ["init", root] });
    await fs.writeFile(path.join(root, "changed.js"), "const change = true;\n");
    const first = await checkWorkspace({ workspaceRoot: root, scope: "changes", scanner });
    assert.equal(first.verdict, "pass");
    assert.equal(first.scope.kind, "changes");
    assert.equal((await readRun(root, first.run_id)).run_id, first.run_id);
    await fs.writeFile(path.join(root, "changed.js"), "const changedAgain = true;\n");
    const second = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner });
    assert.equal(second.recheck_of, first.run_id);
    await fs.unlink(path.join(root, "changed.js"));
    const empty = await checkWorkspace({ workspaceRoot: root, scope: "changes", scanner });
    assert.equal(empty.state, "not_run");
    assert.equal(empty.coverage.requested, 0);
  } finally {
    await removePrivateTempDir(root);
  }
});
