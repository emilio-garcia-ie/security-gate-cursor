import test from "node:test";
import assert from "node:assert/strict";
import { processPolicyViolations } from "../../../scripts/process-policy.mjs";
test("process lint rejects direct imports, aliases, dynamic imports and synchronous shell helpers", () => {
  for (const source of [
    'import { spawn as execute } from "node:child_process";',
    'const child = await import("child_process");',
    'const child = require("node:child_process");',
    'execSync("anything");', 'execFileSync("anything");', 'spawnSync("anything");'
  ]) assert.ok(processPolicyViolations("mcp-server/lib/example.mjs", source).length, source);
  assert.deepEqual(processPolicyViolations("packages/core/src/execution.mjs", 'import { spawn } from "node:child_process";'), []);
  assert.deepEqual(processPolicyViolations("packages/core/test/fixtures/example.mjs", 'import { spawn } from "node:child_process";'), []);
  assert.ok(processPolicyViolations("mcp-server/scripts/smoke.mjs", 'protocolVersion: "old"').length);
});
