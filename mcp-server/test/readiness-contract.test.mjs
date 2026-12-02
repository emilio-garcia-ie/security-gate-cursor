import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { runCommand } from "../../packages/core/src/execution.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
const repository = fileURLToPath(new URL("../../", import.meta.url));

test("CLI doctor accepts --json and rejects an unverified artifact even when an engine is available", async () => {
  const root = await createPrivateTempDir();
  try {
    const bin = path.join(root, "bin"); await fs.mkdir(bin);
    const source = await fs.readFile(new URL("./fixtures/semgrep-readiness.mjs", import.meta.url), "utf8");
    await fs.writeFile(path.join(bin, "semgrep"), `#!${process.execPath}\n${source}`, { mode: 0o700 });
    await fs.writeFile(path.join(bin, "mode"), "valid");
    const cli = path.join(repository, "packages/cli/bin/security-gate.mjs");
    const result = await runCommand({ command: process.execPath, args: [cli, "doctor", "--artifact", path.join(root, "missing artifact"), "--json"], cwd: root, env: { PATH: bin } });
    assert.equal(result.exitCode, 2);
    const output = JSON.parse(result.stdoutBuffer.toString("utf8"));
    assert.equal(output.state, "failed");
    assert.equal(output.verdict, "unknown");
    assert.notEqual(output.engine_ready, true);
    assert.notEqual(output.mcp_verified, true);
    const invalid = await runCommand({ command: process.execPath, args: [cli, "doctor", "--mcp-verified", "true"], cwd: root });
    assert.equal(invalid.exitCode, 2);
    assert.match(invalid.stderr, /Unknown option/);
  } finally { await removePrivateTempDir(root); }
});

test("MCP status requires a real fixture finding, returns structured readiness, and leaves project bytes unchanged", async () => {
  const root = await createPrivateTempDir();
  try {
    const bin = path.join(root, "bin"), app = path.join(root, "application");
    await fs.mkdir(bin); await fs.mkdir(app);
    await fs.writeFile(path.join(app, "app.js"), "unchanged\n");
    const source = await fs.readFile(new URL("./fixtures/semgrep-readiness.mjs", import.meta.url), "utf8");
    await fs.writeFile(path.join(bin, "semgrep"), `#!${process.execPath}\n${source}`, { mode: 0o700 });
    await fs.writeFile(path.join(bin, "mode"), "miss");
    await withMcpHarness({ args: [path.join(repository, "mcp-server/index.mjs")], cwd: app, env: { PATH: bin } }, async ({ callTool }) => {
      const missed = await callTool("security_gate_status", { probe: true });
      assert.equal(missed.isError, true);
      assert.equal(missed.structuredContent.state, "installed_not_ready");
      await fs.writeFile(path.join(bin, "mode"), "valid");
      const ready = await callTool("security_gate_status", { probe: true });
      assert.equal(ready.isError, false);
      assert.equal(ready.structuredContent.state, "ready");
      assert.deepEqual(JSON.parse(ready.content[0].text), ready.structuredContent);
      assert.deepEqual(await fs.readdir(app), ["app.js"]);
      assert.equal(await fs.readFile(path.join(app, "app.js"), "utf8"), "unchanged\n");
    });
  } finally { await removePrivateTempDir(root); }
});

test("MCP recheck uses the stored path set and rejects an attempt to override its scope", async () => {
  const root = await createPrivateTempDir();
  try {
    const bin = path.join(root, "bin"), app = path.join(root, "application");
    await fs.mkdir(bin); await fs.mkdir(app);
    await fs.writeFile(path.join(app, "original.py"), "fixture_value = 42\n");
    const source = await fs.readFile(new URL("./fixtures/semgrep-readiness.mjs", import.meta.url), "utf8");
    await fs.writeFile(path.join(bin, "semgrep"), `#!${process.execPath}\n${source}`, { mode: 0o700 });
    await fs.writeFile(path.join(bin, "mode"), "valid");
    await withMcpHarness({ args: [path.join(repository, "mcp-server/index.mjs")], cwd: app, env: { PATH: bin } }, async ({ callTool }) => {
      const first = (await callTool("security_gate_check", { scope: "workspace" })).structuredContent;
      assert.equal(first.verdict, "pass");
      await fs.writeFile(path.join(app, "later.py"), "fixture_value = 99\n");
      const second = (await callTool("security_gate_check", { recheck_of: first.run_id })).structuredContent;
      assert.equal(second.verdict, "pass");
      assert.deepEqual(second.scope.selected_paths, ["original.py"]);
      assert.equal(second.recheck_of, first.run_id);
      const invalid = await callTool("security_gate_check", { scope: "workspace", recheck_of: first.run_id });
      assert.equal(invalid.isError, true);
      assert.equal(invalid.structuredContent.state, "blocked");
    });
  } finally { await removePrivateTempDir(root); }
});
