import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { runCommand } from "../../packages/core/src/execution.mjs";
import { assertCompleteTap } from "../../scripts/test.mjs";

/** Public smoke commands delegate to maintained offline contract tests, not another MCP client. */
export async function runContractSmoke(label, files) {
  const result = await runCommand({ command: process.execPath, args: ["--test", "--test-reporter=tap", ...files],
    cwd: fileURLToPath(new URL("../../", import.meta.url)), timeoutMs: 120000, maxOutputBytes: 1000000 });
  if (!result.ok) {
    process.stderr.write(result.stdout + result.stderr);
    throw new Error(`${label}: contract tests failed.`);
  }
  assertCompleteTap(result.stdout);
  assert.match(result.stdout, /# pass [1-9]/);
  console.log(`${label}: PASS (offline contract fixtures; not real engine, vendor or host validation).`);
}
