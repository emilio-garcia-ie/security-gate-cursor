import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { runDeepSecAction } from "../lib/deepsec.mjs";
import { runShannonAction, classifyTarget } from "../lib/shannon.mjs";
import { runLabAction } from "../lib/lab-bootstrap.mjs";
import { runLlamaFirewallAction } from "../lib/llamafirewall-advisor.mjs";

const adapters = [runDeepSecAction, runShannonAction, runLabAction, runLlamaFirewallAction];
let savedPath;
test.beforeEach(() => { savedPath = process.env.PATH; process.env.PATH = ""; });
test.afterEach(() => { if (savedPath === undefined) delete process.env.PATH; else process.env.PATH = savedPath; });
async function workspace(t) {
  const root = await createPrivateTempDir();
  t.after(() => removePrivateTempDir(root));
  return root;
}
test("missing optional executables are unavailable, not thrown startup errors", async (t) => {
  const root = await workspace(t);
  const previous = process.env.PATH;
  process.env.PATH = "";
  try {
    for (const adapter of adapters) {
      const result = await adapter({ workspaceRoot: root, action: "status" });
      assert.equal(result.ok, true);
      assert.equal((result.status ?? result).readiness, "unverified");
    }
  } finally { if (previous === undefined) delete process.env.PATH; else process.env.PATH = previous; }
});
test("blocked operations reject before any workspace read or capability probe", async () => {
  for (const [adapter, action] of [[runDeepSecAction, "scan"], [runShannonAction, "pentest"], [runLabAction, "start"], [runLlamaFirewallAction, "unknown"]]) {
    const result = await adapter({ workspaceRoot: "/nonexistent-security-gate-fixture", action });
    assert.equal(result.state, "blocked");
    assert.equal(result.ok, false);
  }
});
test("lab refuses auto-start explicitly without probing", async () => {
  const result = await runLabAction({ workspaceRoot: "/nonexistent-security-gate-fixture", action: "status", autoStartIfReady: true });
  assert.equal(result.state, "blocked");
});
test("Shannon target classification uses the receipt's literal loopback boundary", () => {
  for (const url of ["http://localhost", "http://user:password@127.0.0.1", "http://127.0.0.1/?token=x", "http://127.0.0.1/#fragment", "https://example.invalid"]) assert.equal(classifyTarget(url).ok, false, url);
  for (const url of ["http://127.0.0.1:3000/", "http://[::1]:3000/"]) assert.equal(classifyTarget(url).ok, true, url);
});
test("optional metadata and report directories reject symlink escape", async (t) => {
  const root = await workspace(t), outside = await workspace(t);
  await fs.writeFile(path.join(outside, ".env.local"), "AI_GATEWAY_API_KEY=fixture-secret");
  await fs.symlink(outside, path.join(root, ".deepsec"));
  await assert.rejects(runDeepSecAction({ workspaceRoot: root, action: "status" }), /link|confined|boundary/i);
  await fs.symlink(outside, path.join(root, ".shannon"));
  await assert.rejects(runShannonAction({ workspaceRoot: root, action: "report" }), /link|confined|boundary/i);
  await fs.symlink(path.join(outside, ".env.local"), path.join(root, "requirements.txt"));
  await assert.rejects(runLlamaFirewallAction({ workspaceRoot: root, action: "status" }), /link|confined|boundary/i);
});
test("DeepSec reads bounded metadata and report discovery refuses special entries", async (t) => {
  const root = await workspace(t);
  await fs.mkdir(path.join(root, ".deepsec"));
  await fs.writeFile(path.join(root, ".deepsec/.env.local"), "x".repeat(100001));
  await assert.rejects(runDeepSecAction({ workspaceRoot: root, action: "status" }), /bounded|limit/i);
  await fs.mkdir(path.join(root, ".shannon"));
  await fs.symlink("../missing", path.join(root, ".shannon/report.json"));
  await assert.rejects(runShannonAction({ workspaceRoot: root, action: "report" }), /link|regular/i);
});
