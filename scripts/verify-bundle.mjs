#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withMcpHarness } from "../mcp-server/test/helpers/mcp-harness.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../packages/core/src/paths.mjs";
import { runCommand } from "../packages/core/src/execution.mjs";

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const temporary = await createPrivateTempDir();
try {
  const plugin = path.join(temporary, "plugin ü with spaces");
  const application = path.join(temporary, "unrelated application");
  await fs.mkdir(plugin); await fs.mkdir(application);
  const entrypoint = path.join(plugin, "mcp/index.mjs");
  const rules = await fs.readFile(path.join(repository, "dist/rules/default.yml"));
  assert.deepEqual(rules, await fs.readFile(path.join(repository, "packages/core/rules/default.yml")));
  await fs.mkdir(path.join(plugin, "mcp"));
  await fs.mkdir(path.join(plugin, "rules"));
  await fs.copyFile(path.join(repository, "dist/mcp/index.mjs"), entrypoint);
  await fs.copyFile(path.join(repository, "dist/mcp/job-worker.mjs"), path.join(plugin, "mcp/job-worker.mjs"));
  await fs.writeFile(path.join(plugin, "rules/default.yml"), rules);
  const worker = await runCommand({ command: process.execPath, args: [path.join(plugin, "mcp/job-worker.mjs")], cwd: application,
    stdinData: JSON.stringify({ command: process.execPath, args: ["-e", "process.stdout.write('fixture-ready')"], cwd: application, timeoutMs: 1000, maxOutputBytes: 1000 }) + "\n",
    keepStdinOpen: true, timeoutMs: 3000 });
  assert.equal(worker.ok, true);
  const execution = JSON.parse(worker.stdoutBuffer.toString("utf8"));
  assert.equal(execution.ok, true);
  assert.equal(execution.stdout, "fixture-ready");
  await fs.writeFile(path.join(application, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{},"node_modules/alpha":{"version":"1.2.3"}}}');
  await withMcpHarness({ args: [entrypoint], cwd: application, env: { PATH: plugin } }, async ({ listTools, callTool }) => {
    assert.equal((await listTools()).tools.length, 13);
    const readiness = await callTool("security_gate_status", { probe: true });
    assert.equal(readiness.structuredContent.state, "installed_not_ready");
    assert.equal(readiness.structuredContent.engine_ready, false);
    assert.equal(readiness.structuredContent.mcp_verified, true);
    assert.equal(readiness.isError, true);
    const result = await callTool("intel_refresh", { workspaceRoot: application });
    assert.equal(result.isError, true);
    assert.equal(result.structuredContent.state, "blocked");
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    assert.deepEqual(await fs.readdir(application), ["package-lock.json"]);
    const cancel = await callTool("security_gate_cancel", { workspaceRoot: application, run_id: "unknown" });
    assert.equal(cancel.structuredContent.state, "blocked");
    assert.equal(cancel.isError, true);
    const check = await callTool("security_gate_check", { workspaceRoot: application, scope: "workspace" });
    assert.equal(check.isError, true);
    assert.equal(check.structuredContent.state, "failed");
    assert.equal(check.structuredContent.verdict, "unknown");
    assert.equal(check.structuredContent.provenance.ruleset.path, "default.yml");
    assert.equal(check.structuredContent.errors[0].code, "semgrep_invalid");
    assert.deepEqual(JSON.parse(check.content[0].text), check.structuredContent);
  });
  console.log("PASS: isolated MCP and supervisor bundles, offline rules, network denial, unknown-job cancellation, and missing-engine failure (13 tools). Real-engine readiness and Cursor installation remain unverified.");
} catch (error) {
  console.error(error.message);
  if (error.stderr) console.error(error.stderr);
  process.exitCode = 1;
} finally { await removePrivateTempDir(temporary); }
