import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { McpHarnessError, withMcpHarness } from "./helpers/mcp-harness.mjs";

const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const server = path.resolve(testDirectory, "..", "index.mjs");
const fixture = path.resolve(testDirectory, "fixtures", "mcp-exits.mjs");
const repository = path.resolve(testDirectory, "..", "..");

test("MCP harness completes negotiated initialization and lists the public tools", async () => {
  await withMcpHarness({ args: [server], cwd: repository }, async ({ listTools, callTool }) => {
    const tools = await listTools();
    const names = tools.tools.map((tool) => tool.name);
    assert.ok(names.includes("security_gate_status"));
    const status = await callTool("security_gate_status");
    assert.equal(status.isError, undefined);
  });
});

test("MCP harness reports immediate server stderr instead of a generic timeout", async () => {
  await assert.rejects(
    () => withMcpHarness({ args: [fixture], cwd: repository, timeoutMs: 500 }, async () => {}),
    (error) => error instanceof McpHarnessError && /fixture server exited/.test(error.stderr) && error.elapsedMs < 1_000
  );
});

test("intel refresh is default-denied until network consent is explicit", async () => {
  await withMcpHarness({ args: [server], cwd: repository }, async ({ callTool }) => {
    const response = await callTool("intel_refresh", { workspaceRoot: repository });
    const body = JSON.parse(response.content[0].text);
    assert.equal(body.state, "blocked");
    assert.match(body.limitations.join(" "), /not authorized/i);
  });
});
