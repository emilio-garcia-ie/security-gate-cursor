import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
import { normalizeLegacyResult } from "../lib/legacy-contract.mjs";
import { createResult } from "../../packages/core/src/results.mjs";
const server = fileURLToPath(new URL("../index.mjs", import.meta.url));
const actions = { deepsec_review: ["status", "install_plan", "report", "scan"], shannon_pentest: ["status", "install_plan", "report", "pentest"],
  lab_bootstrap: ["status", "install_plan", "start"], llamafirewall_advisor: ["status", "install_plan", "snippet"], semgrep_scan: ["status", "scan_text"] };
test("all compatibility actions have output schemas, matching JSON and explicit non-scan verdicts", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ listTools, callTool }) => {
    const { tools } = await listTools();
    assert.equal(tools.length, 13);
    for (const tool of tools) assert.equal(tool.outputSchema?.type, "object", tool.name);
    for (const [name, list] of Object.entries(actions)) for (const action of list) {
      const response = await callTool(name, { action }); const value = response.structuredContent;
      assert.deepEqual(JSON.parse(response.content[0].text), value);
      assert.equal(value.schema_version, "legacy-1"); assert.equal(value.verdict, "unknown");
      assert.equal(value.state, value.ok ? "completed" : "blocked"); assert.equal(response.isError, !value.ok);
      assert.ok(!JSON.stringify(response).includes(root));
    }
    assert.deepEqual(await fs.readdir(root), []);
  });
});
test("compatibility unsafe metadata errors are schema-shaped and redact paths", async (t) => {
  const root = await createPrivateTempDir(), outside = await createPrivateTempDir();
  t.after(async () => { await removePrivateTempDir(root); await removePrivateTempDir(outside); });
  await fs.symlink(outside, path.join(root, ".deepsec"));
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    const response = await callTool("deepsec_review");
    assert.equal(response.isError, true); assert.equal(response.structuredContent.schema_version, "legacy-1");
    assert.equal(response.structuredContent.state, "failed"); assert.equal(response.structuredContent.verdict, "unknown");
    assert.ok(!JSON.stringify(response).includes(root)); assert.ok(!JSON.stringify(response).includes(outside));
  });
});

test("compatibility normalization rejects invented passes and inconsistent scan coverage", () => {
  for (const payload of [{ ok: true, verdict: "pass" }, { ok: true, state: "failed" }, { ok: true, schema_version: "future" }, { ok: true, unexpected: true }]) {
    assert.throws(() => normalizeLegacyResult("deepsec_review", payload));
  }
  const result = createResult({ runId: "fixture", state: "completed", coverage: { requested: 1, scanned: 1 } });
  assert.equal(normalizeLegacyResult("semgrep_scan", { ...result, ok: true }).verdict, "pass");
  assert.throws(() => normalizeLegacyResult("deepsec_review", { ...result, ok: true }));
  assert.throws(() => normalizeLegacyResult("semgrep_scan", { ...result, ok: false }));
  assert.throws(() => normalizeLegacyResult("semgrep_scan", { ...result, ok: true, coverage: { requested: 1, scanned: 0, skipped: 1, errors: 0 } }));
});
