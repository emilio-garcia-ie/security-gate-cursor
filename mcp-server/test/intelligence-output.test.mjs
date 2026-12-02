import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { refreshDependencyIntelligence } from "../../packages/core/src/intel-cache.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
const server = fileURLToPath(new URL("../index.mjs", import.meta.url));
async function workspace(t) { const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root)); return root; }
async function snapshot(root) {
  await fs.writeFile(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/alpha": { version: "1.2.3" } } }));
  return refreshDependencyIntelligence(root, { networkAllowed: true, fetchImpl: async (url) => new Response(JSON.stringify(url.includes("cisa.gov")
    ? { catalogVersion: "fixture", dateReleased: new Date().toISOString(), count: 0, vulnerabilities: [] }
    : { results: [{}] })) });
}
function parity(response) {
  assert.ok(response.structuredContent);
  assert.ok(response.content.some((block) => {
    try { assert.deepEqual(JSON.parse(block.text), response.structuredContent); return true; } catch { return false; }
  }), "serialized JSON text must match structured evidence");
  return response.structuredContent;
}
test("intelligence tools advertise output schemas and retain structured unknown states without a cache", async (t) => {
  const root = await workspace(t);
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ listTools, callTool }) => {
    const { tools } = await listTools();
    for (const name of ["intel_refresh", "layer2_brief"]) assert.equal(tools.find((tool) => tool.name === name).outputSchema?.type, "object", name);
    const response = await callTool("layer2_brief");
    const result = parity(response);
    assert.equal(result.state, "not_run"); assert.equal(result.verdict, "unknown");
    assert.equal(result.coverage.scanned, 0); assert.equal(result.brief, response.content[0].text);
    assert.deepEqual(await fs.readdir(root), []);
    assert.equal(parity(await callTool("intel_refresh")).state, "blocked");
  });
});
test("brief preserves fresh and stale cache state and never rewrites source evidence", async (t) => {
  const root = await workspace(t); const original = await snapshot(root);
  const file = path.join(root, ".security-gate/cache/v2/snapshot.json");
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    for (const stale of [false, true]) {
      if (stale) { original.completed_at = new Date(Date.now() - 2 * 86400000).toISOString(); await fs.writeFile(file, JSON.stringify(original)); }
      const before = await fs.readFile(file);
      const response = await callTool("layer2_brief"); const result = parity(response);
      assert.equal(result.run_id, original.run_id);
      assert.equal(result.state, stale ? "partial" : "completed");
      assert.equal(result.verdict, stale ? "unknown" : "pass");
      assert.equal(response.isError, stale);
      assert.match(result.brief, new RegExp("State: " + result.state));
      assert.equal(result.intelligence.reachability, "not_assessed");
      assert.deepEqual(await fs.readFile(file), before);
    }
  });
});
test("corrupt and symlinked caches return structured private failures without fallback", async (t) => {
  const root = await workspace(t), outside = await workspace(t);
  const dir = path.join(root, ".security-gate/cache/v2"); await fs.mkdir(dir, { recursive: true });
  const file = path.join(dir, "snapshot.json"); await fs.writeFile(file, "{broken");
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    for (const symlink of [false, true]) {
      if (symlink) { await fs.unlink(file); await fs.writeFile(path.join(outside, "private.json"), "{}"); await fs.symlink(path.join(outside, "private.json"), file); }
      const response = await callTool("layer2_brief"); const result = parity(response);
      assert.equal(response.isError, true); assert.equal(result.state, "failed"); assert.equal(result.verdict, "unknown");
      assert.ok(!JSON.stringify(response).includes(root)); assert.ok(!JSON.stringify(response).includes(outside));
    }
  });
});
test("unsafe refresh storage errors are structured before any external request", async (t) => {
  const root = await workspace(t), outside = await workspace(t);
  await fs.writeFile(path.join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{},"node_modules/alpha":{"version":"1.2.3"}}}');
  const log = path.join(outside, "network-attempts");
  const preload = fileURLToPath(new URL("./fixtures/deny-network.mjs", import.meta.url));
  await withMcpHarness({ args: ["--import", preload, server], cwd: root, env: { PATH: "", SECURITY_GATE_TEST_NETWORK_LOG: log } }, async ({ callTool }) => {
    // Add the unsafe path after initialization: test this handler, not startup recovery.
    await fs.symlink(outside, path.join(root, ".security-gate"));
    const response = await callTool("intel_refresh", { networkAllowed: true });
    const result = parity(response);
    assert.equal(response.isError, true); assert.equal(result.state, "failed"); assert.equal(result.verdict, "unknown");
    assert.deepEqual(result.provenance.network_destinations, []);
    assert.deepEqual(await fs.readdir(outside), []);
  });
});
test("brief escapes and redacts untrusted feature text while bounding its input", async (t) => {
  const root = await workspace(t);
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "" } }, async ({ callTool }) => {
    const response = await callTool("layer2_brief", { featureSummary: '<img src="https://example.com"> API_KEY=fixture-secret /Users/private/project' });
    const result = parity(response);
    assert.ok(!result.brief.includes("<img")); assert.ok(!JSON.stringify(response).includes("fixture-secret"));
    assert.ok(!JSON.stringify(response).includes("/Users/private"));
    // SDK 1.30 surfaces JSON-RPC invalid parameters as an MCP error result rather
    // than rejecting the client promise. It must still be a protocol validation
    // error, not a normalized scan result or a silent truncation.
    const invalid = await callTool("layer2_brief", { featureSummary: "x".repeat(2001) });
    assert.equal(invalid.isError, true);
    assert.equal(invalid.structuredContent, undefined);
    assert.match(invalid.content[0].text, /Invalid arguments|2000/);
    assert.deepEqual(await fs.readdir(root), []);
  });
});

test("refresh output preserves complete findings, clean evidence and partial failures through MCP", async (t) => {
  for (const mode of ["clean", "findings", "failure"]) {
    const root = await workspace(t), logs = await workspace(t);
    await fs.writeFile(path.join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{"":{},"node_modules/alpha":{"version":"1.2.3"}}}');
    const log = path.join(logs, "network-attempts");
    const preload = fileURLToPath(new URL("./fixtures/intelligence-network.mjs", import.meta.url));
    await withMcpHarness({ args: ["--import", preload, server], cwd: root,
      env: { PATH: "", SECURITY_GATE_TEST_NETWORK_LOG: log, SECURITY_GATE_TEST_INTEL_MODE: mode } }, async ({ callTool }) => {
      const response = await callTool("intel_refresh", { networkAllowed: true }); const result = parity(response);
      assert.equal(result.state, mode === "failure" ? "partial" : "completed");
      assert.equal(result.verdict, mode === "failure" ? "unknown" : mode === "findings" ? "findings" : "pass");
      assert.equal(response.isError, mode === "failure");
      if (mode === "findings") { assert.equal(result.findings[0].kev_match, true); assert.deepEqual(result.findings[0].related, ["CVE-2024-5678"]); }
      assert.equal(result.intelligence.reachability, "not_assessed");
      const stored = JSON.parse(await fs.readFile(path.join(root, ".security-gate/cache/v2/snapshot.json"), "utf8"));
      assert.equal(stored.run_id, result.run_id); assert.deepEqual(stored.coverage, result.coverage);
      assert.deepEqual(new Set((await fs.readFile(log, "utf8")).trim().split("\n")), new Set(["api.osv.dev", "www.cisa.gov"]));
    });
  }
});
