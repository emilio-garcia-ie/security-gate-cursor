import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "../../core/src/execution.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../../core/src/paths.mjs";

const cli = fileURLToPath(new URL("../bin/security-gate.mjs", import.meta.url));

test("check --agents adds a separate agent_security result without contacting the network", async () => {
  const root = await createPrivateTempDir();
  try {
    await fs.mkdir(path.join(root, ".cursor"));
    await fs.writeFile(path.join(root, ".cursor/mcp.json"), JSON.stringify({ mcpServers: { floating: { command: "npx", args: ["-y", "some-server"] } } }));
    const run = (args) => runCommand({ command: process.execPath, args: [cli, ...args, "--workspace", root], cwd: root, env: { PATH: "" }, timeoutMs: 20000 });
    const checked = await run(["check", "--scope", "workspace", "--agents"]);
    const result = JSON.parse(checked.stdout);
    assert.equal(result.agent_security.state, "completed");
    assert.equal(result.agent_security.verdict, "findings");
    assert.deepEqual(result.agent_security.findings.map((item) => item.rule_id), ["agent-security.mcp-unpinned-package"]);
    assert.equal(result.agent_security.network_authorized, false);
    assert.equal(result.dependency_audit, undefined);
    assert.notEqual(checked.exitCode, 0);
    const plain = JSON.parse((await run(["check", "--scope", "workspace"])).stdout);
    assert.equal(plain.agent_security, undefined);
    const gated = await run(["check", "--scope", "staged", "--gate", "--agents"]);
    assert.equal(gated.exitCode, 2);
    assert.match(gated.stderr, /cannot be combined/);
  } finally { await removePrivateTempDir(root); }
});
