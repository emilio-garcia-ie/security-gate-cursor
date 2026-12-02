import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";

test("MCP cancel operates on an owned managed job with structured output and rejects replay", async () => {
  const root = await createPrivateTempDir();
  try {
    const fixture = fileURLToPath(new URL("./fixtures/mcp-managed-job.mjs", import.meta.url));
    await withMcpHarness({ args: [fixture, root], cwd: root }, async ({ listTools, callTool }) => {
      const { tools } = await listTools();
      assert.ok(tools[0].outputSchema);
      const job = JSON.parse(await fs.readFile(path.join(root, "fixture-job.json")));
      const cancelled = await callTool("security_gate_cancel", { run_id: job.run_id });
      assert.equal(cancelled.structuredContent.state, "cancelled");
      assert.equal(cancelled.structuredContent.verdict, "unknown");
      assert.equal(cancelled.isError, false);
      assert.deepEqual(JSON.parse(cancelled.content[0].text), cancelled.structuredContent);
      const repeated = await callTool("security_gate_cancel", { run_id: job.run_id });
      assert.equal(repeated.structuredContent.state, "blocked");
      assert.equal(repeated.isError, true);
    });
  } finally { await removePrivateTempDir(root); }
});
