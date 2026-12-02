/** Static guardrail, not a JavaScript parser or a sandbox. Tests may create controlled children. */
export function processPolicyViolations(file, source) {
  const relative = file.replaceAll("\\", "/");
  if (relative === "packages/core/src/execution.mjs" || relative.includes("/test/")) return [];
  const violations = [];
  if (/(?:from\s*|import\s*\(|require\s*\()\s*["'](?:node:)?child_process["']/.test(source)) {
    violations.push(`${relative}: direct child_process imports are prohibited; use the shared executor.`);
  }
  if (/\b(?:spawnSync|execSync|execFileSync)\s*\(/.test(source)) violations.push(`${relative}: synchronous subprocesses are prohibited.`);
  if (relative.startsWith("mcp-server/scripts/") && /protocolVersion\s*:/.test(source)) violations.push(`${relative}: use the SDK harness, not a hard-coded MCP protocol.`);
  return violations;
}
