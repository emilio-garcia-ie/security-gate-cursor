import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { runCommand } from "../../core/src/execution.mjs";
import { withMcpHarness } from "../../../mcp-server/test/helpers/mcp-harness.mjs";
import { fixture, ready } from "./helpers/lifecycle-fixture.mjs";
import { installCursor, upgradeCursor } from "../src/lifecycle.mjs";
const repository = fileURLToPath(new URL("../../../", import.meta.url));
const read = (file) => fs.readFile(new URL(`../../../${file}`, import.meta.url), "utf8");

test("previous command-less artifacts upgrade with an intact backup", async (t) => {
  const previous = await fixture(t, "0.4.0", { legacy: true });
  const next = await fixture(t, "0.4.1");
  const before = await previous.readArtifact(previous.artifactRoot);
  assert.equal(before.files.has("commands/check-changes.md"), false);
  await installCursor({ ...previous, probe: async () => ready });
  const result = await upgradeCursor({ ...previous, artifactRoot: next.artifactRoot, probe: async () => ready });
  assert.equal((await previous.readArtifact(previous.target, { installed: true })).files.has("commands/check-changes.md"), true);
  assert.equal((await previous.readArtifact(result.backup_directory, { installed: true })).digest, before.digest);
});

test("Cursor commands reference available structured tools and preserve explicit scopes", async () => {
  const plugin = JSON.parse(await read(".cursor-plugin/plugin.json"));
  assert.equal(plugin.commands, "./commands/");
  assert.equal(plugin.hooks, "./hooks/hooks.json");
  const commands = { "check-changes": "security_gate_check", "check-dependencies": "security_gate_check", "check-agent-setup": "security_gate_check", recheck: "security_gate_check", "show-report": "security_gate_report", doctor: "security_gate_status" };
  await withMcpHarness({ args: ["mcp-server/index.mjs"], cwd: repository }, async ({ listTools }) => {
    const tools = (await listTools()).tools;
    for (const [command, tool] of Object.entries(commands)) {
      const markdown = await read(`commands/${command}.md`);
      assert.match(markdown, /^---\nname: [^\n]+\ndescription: [^\n]+\n---/);
      assert.ok(markdown.includes(tool));
      assert.ok(tools.some((item) => item.name === tool && item.outputSchema));
    }
  });
  assert.match(await read("skills/security-gate/SKILL.md"), /omitting `scope`/);
  for (const rule of ["onboarding-and-keys", "security-planning"]) {
    assert.match(await read(`rules/${rule}.mdc`), /alwaysApply: false/);
    assert.doesNotMatch(await read(`rules/${rule}.mdc`), /globs:/);
  }
});

test("session hint exits without stdin, probes or a readiness claim", async () => {
  const result = await runCommand({ command: process.execPath, args: ["hooks/session-hint.mjs"], cwd: repository,
    env: { PATH: "" }, stdinData: "", keepStdinOpen: true, timeoutMs: 2000 });
  assert.equal(result.ok, true);
  assert.deepEqual(JSON.parse(result.stdout), {});
  assert.match(result.stderr, /No scan has run/);
  assert.ok(result.stderr.length < 180);
  assert.doesNotMatch(result.stderr, /ready|DeepSec|Shannon|LlamaFirewall|tier/i);
});

test("onboarding dry-run needs no optional tools and does not claim readiness", async () => {
  const result = await runCommand({ command: process.execPath, args: ["scripts/onboard.mjs", "--dry-run"], cwd: repository,
    env: { PATH: "" }, timeoutMs: 2000 });
  assert.equal(result.ok, true, result.stderr);
  assert.match(result.stdout, /setup/);
  assert.match(result.stdout, /No readiness check/);
  assert.doesNotMatch(result.stdout, /will replace|detected|installation complete/i);
});
