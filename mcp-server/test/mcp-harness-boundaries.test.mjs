import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
const fixture = fileURLToPath(new URL("./fixtures/mcp-adversarial.mjs", import.meta.url));
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { if (error.code === "ESRCH") return false; throw error; } };

test("harness early-exit diagnostics contain exit status, operation and redacted stderr", async () => {
  await assert.rejects(withMcpHarness({ args: [fixture, "exit"], timeoutMs: 1000 }, async () => {}), (error) => {
    assert.equal(error.exitCode, 7);
    assert.equal(error.pendingOperation, "initialize");
    assert.match(error.stderr, /REDACTED/);
    assert.doesNotMatch(error.stderr, /fixture-secret/);
    return true;
  });
});
test("harness bounds stderr and rejects malformed protocol rather than waiting for timeout", async () => {
  for (const [mode, field] of [["overflow", "overflowed"], ["malformed", "protocolFailed"]]) {
    await assert.rejects(withMcpHarness({ args: [fixture, mode], timeoutMs: 1000, maxOutputBytes: 4096 }, async () => {}), (error) => {
      assert.equal(error[field], true);
      assert.ok(Buffer.byteLength(error.stderr) <= 4096);
      return true;
    });
  }
});
test("harness timeout waits for forced cleanup of a server ignoring SIGTERM", async () => {
  const root = await createPrivateTempDir(), marker = path.join(root, "pid");
  let pid;
  try {
    await assert.rejects(withMcpHarness({ args: [fixture, "hang", marker], timeoutMs: 500 }, async () => {}));
    pid = Number(await fs.readFile(marker, "utf8"));
    assert.equal(alive(pid), false, "harness must finish forced cleanup before returning");
  } finally {
    if (!pid) { try { pid = Number(await fs.readFile(marker, "utf8")); } catch {} }
    if (pid && alive(pid)) process.kill(pid, "SIGKILL");
    await removePrivateTempDir(root);
  }
});
