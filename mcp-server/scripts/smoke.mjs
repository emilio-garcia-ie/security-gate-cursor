#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withMcpHarness } from "../test/helpers/mcp-harness.mjs";

const directory = path.dirname(fileURLToPath(import.meta.url));
const server = path.resolve(directory, "..", "index.mjs");
const repository = path.resolve(directory, "..", "..");
const expectedTools = [
  "handbrake_scan", "project_profile", "intel_refresh", "layer2_brief", "lab_bootstrap",
  "deepsec_review", "shannon_pentest", "llamafirewall_advisor", "semgrep_scan",
  "security_gate_status", "security_gate_check", "security_gate_report", "security_gate_cancel"
];

try {
  const summary = await withMcpHarness({ args: [server], cwd: repository }, async ({ listTools, callTool }) => {
    const toolList = await listTools();
    const names = toolList.tools.map((tool) => tool.name);
    const missing = expectedTools.filter((name) => !names.includes(name));
    if (missing.length) throw new Error(`missing tools: ${missing.join(", ")}`);
    const status = await callTool("security_gate_status");
    if (status.isError) throw new Error("security_gate_status returned an MCP error");
    return { toolCount: names.length, toolNames: names, statusTextLength: status.content?.[0]?.text?.length ?? 0 };
  });
  console.log(JSON.stringify(summary, null, 2));
  console.error("[smoke] OK");
} catch (error) {
  console.error(`[smoke] FAIL — ${error.message}`);
  if (error.stderr) console.error(error.stderr.trim());
  process.exitCode = 1;
}
