import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { runCommand } from "../../packages/core/src/execution.mjs";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
test("MCP blocked refresh returns matching structured/text results and flags the error", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{},"node_modules/alpha":{"version":"1.2.3"}}}');
    await withMcpHarness({ args: [path.join(repo, "mcp-server/index.mjs")], cwd: root }, async ({ callTool }) => {
      const result = await callTool("intel_refresh", { workspaceRoot: root });
      assert.equal(result.isError, true);
      assert.deepEqual(result.structuredContent, JSON.parse(result.content[0].text));
      assert.equal(result.structuredContent.verdict, "unknown");
      assert.deepEqual(await fs.readdir(root), ["package-lock.json"]);
    });
  } finally { await removePrivateTempDir(root); }
});

test("MCP brief cannot silently downgrade corrupt v2 to old cache evidence", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.mkdir(path.join(root, ".security-gate/cache/v2"), { recursive: true });
    await fs.writeFile(path.join(root, ".security-gate/cache/v2/snapshot.json"), '{"schema_version":"unknown"}');
    await fs.writeFile(path.join(root, ".security-gate/cache/osv-samples.json"), "[]");
    await withMcpHarness({ args: [path.join(repo, "mcp-server/index.mjs")], cwd: root }, async ({ callTool }) => {
      const result = await callTool("layer2_brief", { workspaceRoot: root });
      assert.equal(result.isError, true);
    });
  } finally { await removePrivateTempDir(root); }
});

test("public audit CLI defaults to blocked and persists the same normalized evidence", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "package.json"), "{}");
    const result = await runCommand({ command: process.execPath, args: [path.join(repo, "scripts/audit-deps.mjs")], cwd: root });
    assert.equal(result.exitCode, 2);
    const report = JSON.parse(result.stdout);
    assert.equal(report.state, "blocked");
    assert.equal(report.verdict, "unknown");
    assert.deepEqual(JSON.parse(await fs.readFile(path.join(root, ".security-gate/reports/audit-deps-latest.json"), "utf8")), report);
    assert.deepEqual(report.provenance.network_destinations, []);
  } finally { await removePrivateTempDir(root); }
});
