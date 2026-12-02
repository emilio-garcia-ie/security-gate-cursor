import assert from "node:assert/strict";
import test from "node:test";
import { runCommand } from "../src/execution.mjs";

test("an auditor ignoring SIGTERM is forcibly stopped within a bounded grace period", async () => {
  const started = performance.now();
  const result = await runCommand({ command: process.execPath, args: ["-e", "process.on('SIGTERM',()=>{}); setTimeout(()=>process.exit(0),1800)"], timeoutMs: 250, killGraceMs: 100 });
  assert.equal(result.timedOut, true);
  assert.ok(performance.now() - started < 1400, "timeout must not wait for the auditor to exit voluntarily");
});

test("cancellation already requested never invokes a missing executable", async () => {
  const controller = new AbortController(); controller.abort();
  const result = await runCommand({ command: "security-gate-nonexistent-fixture", signal: controller.signal });
  assert.equal(result.cancelled, true);
  assert.equal(result.ok, false);
});
