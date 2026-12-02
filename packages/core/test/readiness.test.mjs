import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import * as core from "../src/index.mjs";

function getReadiness(options) {
  assert.equal(typeof core.getReadiness, "function", "a shared engine-backed readiness service must exist");
  return core.getReadiness(options);
}
function runner(mode = "valid", roots = []) {
  return async (request) => {
    roots.push(request.cwd);
    if (request.args.includes("--version")) return { ok: true, exitCode: 0, stdout: "1.100.0\n", stderr: "" };
    const file = request.args.at(-1);
    assert.match(await fs.readFile(path.join(request.cwd, file), "utf8"), /fixture/);
    assert.ok(request.args.includes("--metrics=off"));
    const vulnerable = file === "vulnerable.py";
    const results = mode === "miss" || !vulnerable ? [] : [{ check_id: "security-gate-hardcoded-password", path: file, start: { line: 1 }, extra: { message: "Fixture", severity: "ERROR" } }];
    return { exitCode: results.length ? 1 : 0, stdout: mode === "malformed" ? "{}" : JSON.stringify({ results, errors: [], paths: { scanned: mode === "no-coverage" ? [] : [file] } }), stderr: "" };
  };
}

test("readiness is read-only without an explicit probe", async () => {
  const result = await getReadiness({ runner: async () => { assert.fail("must not invoke an engine"); } });
  assert.equal(result.state, "installed_not_ready");
  assert.equal(result.probe_used, false);
});

test("version success, malformed output, missing coverage and missed findings never establish readiness", async () => {
  for (const mode of ["miss", "malformed", "no-coverage"]) {
    const result = await getReadiness({ probe: true, mcpVerified: true, runner: runner(mode) });
    assert.equal(result.state, "installed_not_ready");
    assert.equal(result.engine_ready, false);
  }
});

test("readiness requires both fixture scans and verified MCP, and cleans private fixtures", async () => {
  const roots = [];
  const engineOnly = await getReadiness({ probe: true, runner: runner() });
  assert.equal(engineOnly.engine_ready, true);
  assert.equal(engineOnly.state, "installed_not_ready");
  const verified = await getReadiness({ probe: true, mcpVerified: true, runner: runner("valid", roots) });
  assert.equal(verified.state, "ready");
  assert.equal(verified.self_check.safe, "pass");
  assert.equal(verified.self_check.vulnerable, "findings");
  for (const root of new Set(roots)) await assert.rejects(fs.access(root));
  assert.doesNotMatch(JSON.stringify(verified), /security-gate-readiness-/);
});

test("readiness turns unavailable engines and thrown probes into actionable non-ready results", async () => {
  const result = await getReadiness({ probe: true, mcpVerified: true, runner: async () => { throw new Error("token=private-fixture"); } });
  assert.equal(result.state, "installed_not_ready");
  assert.match(result.next_action, /Semgrep/);
  assert.doesNotMatch(JSON.stringify(result), /private-fixture/);
});
