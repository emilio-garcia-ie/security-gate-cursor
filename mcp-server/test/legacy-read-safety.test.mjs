import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { runHandbrakeScan, parseDotEnv } from "../lib/handbrake.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
const server = fileURLToPath(new URL("../index.mjs", import.meta.url));
async function workspace(t) { const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root)); return root; }

test("handbrake rejects escaped or oversized environment files instead of ignoring them", async (t) => {
  const root = await workspace(t), outside = await workspace(t);
  await fs.writeFile(path.join(outside, "private.env"), "NODE_ENV=production\n");
  await fs.symlink(path.join(outside, "private.env"), path.join(root, ".env"));
  await assert.rejects(runHandbrakeScan(root), /link|confined/i);
  await fs.unlink(path.join(root, ".env"));
  await fs.writeFile(path.join(root, ".env"), "x".repeat(100001));
  await assert.rejects(runHandbrakeScan(root), /bound|limit/i);
});
test("dotenv parser rejects malformed and prototype keys and preserves simple valid declarations", () => {
  for (const input of ["NODE_ENV", "NODE_ENV='unterminated", "__proto__=value", "constructor=value", "NODE_ENV=$(anything)"]) assert.throws(() => parseDotEnv(input));
  const values = parseDotEnv("# comment\nexport NODE_ENV='production'\nDATABASE_URL=postgresql://user:password@localhost/dev\n");
  assert.equal(values.NODE_ENV, "production");
  assert.equal(values.DATABASE_URL, "postgresql://user:password@localhost/dev");
});
test("MCP metadata failures are structured, non-clean and redact private workspace paths", async (t) => {
  const root = await workspace(t), outside = await workspace(t);
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    for (const content of ["{malformed", "null", "[]", '{"dependencies":[]}']) {
      await fs.writeFile(path.join(root, "package.json"), content);
      const result = await callTool("project_profile");
      assert.equal(result.isError, true);
      assert.equal(result.structuredContent.state, "failed");
      assert.equal(result.structuredContent.verdict, "unknown");
      assert.ok(!JSON.stringify(result).includes(root));
    }
    await fs.unlink(path.join(root, "package.json"));
    await fs.writeFile(path.join(outside, "pkg.json"), '{"dependencies":{"next":"1"}}');
    await fs.symlink(path.join(outside, "pkg.json"), path.join(root, "package.json"));
    assert.equal((await callTool("project_profile")).isError, true);
    await fs.symlink(path.join(outside, "pkg.json"), path.join(root, ".env"));
    const handbrake = await callTool("handbrake_scan");
    assert.equal(handbrake.isError, true);
    assert.equal(handbrake.structuredContent.dynamic_allowed, false);
    assert.ok(!JSON.stringify(handbrake).includes(outside));
    const report = await callTool("security_gate_report", { run_id: "missing" });
    assert.equal(report.isError, true);
    assert.equal(report.structuredContent.state, "failed");
    assert.ok(!JSON.stringify(report).includes(root));
  });
});
test("valid project metadata stays descriptive and does not recommend enabled dynamic execution", async (t) => {
  const root = await workspace(t);
  await fs.writeFile(path.join(root, "package.json"), '{"dependencies":{"next":"15.0.0","langchain":"1.0.0"}}');
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    const result = await callTool("project_profile");
    assert.equal(result.isError, false);
    assert.deepEqual(result.structuredContent.languages, ["javascript"]);
    assert.equal(result.structuredContent.agentic, true);
    assert.equal(result.structuredContent.recommended_dynamic_engine, "none");
    assert.equal(result.structuredContent.verdict, "unknown");
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  });
});
