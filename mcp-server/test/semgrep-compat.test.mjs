import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
const repository = fileURLToPath(new URL("../../", import.meta.url));

test("legacy Semgrep retains skipped scope evidence and uses structured errors", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  const bin = path.join(root, "bin"), app = path.join(root, "app");
  await fs.mkdir(bin); await fs.mkdir(app);
  await fs.writeFile(path.join(app, "safe.py"), "value = 42\n");
  await fs.writeFile(path.join(app, "binary.dat"), Buffer.from([0, 1, 2]));
  const source = await fs.readFile(new URL("./fixtures/semgrep-readiness.mjs", import.meta.url), "utf8");
  await fs.writeFile(path.join(bin, "semgrep"), `#!${process.execPath}\n${source}`, { mode: 0o700 });
  await fs.writeFile(path.join(bin, "mode"), "valid");
  await withMcpHarness({ args: [path.join(repository, "mcp-server/index.mjs")], cwd: app, env: { PATH: bin } }, async ({ callTool }) => {
    const result = await callTool("semgrep_scan", { action: "scan_path" });
    const data = JSON.parse(result.content[0].text);
    assert.equal(data.state, "partial");
    assert.equal(data.verdict, "unknown");
    assert.equal(data.coverage.skipped, 1);
    assert.equal(result.isError, true);
    assert.deepEqual(result.structuredContent, data);
    const blocked = await callTool("semgrep_scan", { action: "scan_path", extra_args: ["--autofix"] });
    assert.equal(blocked.isError, true);
    assert.equal(blocked.structuredContent.state, "blocked");
    assert.equal(blocked.structuredContent.verdict, "unknown");
  });
});
test("legacy status handles missing engine and advanced denials carry MCP error status", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  await withMcpHarness({ args: [path.join(repository, "mcp-server/index.mjs")], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    const status = await callTool("semgrep_scan", { action: "status" });
    assert.equal(status.structuredContent.engine, "none");
    for (const [tool, action] of [["deepsec_review", "scan"], ["shannon_pentest", "pentest"], ["lab_bootstrap", "start"]]) {
      const result = await callTool(tool, { action });
      assert.equal(result.isError, true);
      assert.equal(result.structuredContent.state, "blocked");
      assert.equal(result.structuredContent.verdict, "unknown");
    }
  });
});
