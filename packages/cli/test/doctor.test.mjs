import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "../../core/src/paths.mjs";
import { runCommand } from "../../core/src/execution.mjs";

const sdkServer = import.meta.resolve("@modelcontextprotocol/sdk/server/index.js");
const sdkTransport = import.meta.resolve("@modelcontextprotocol/sdk/server/stdio.js");
const sdkTypes = import.meta.resolve("@modelcontextprotocol/sdk/types.js");
const expected = { state: "ready", semgrep: "1.100.0", engine_ready: true, mcp_verified: true,
  probe_used: true, self_check: { safe: "pass", vulnerable: "findings", ruleset_sha256: "a".repeat(64) }, next_action: "Check changes." };

async function fixture(t, code) {
  const root = await createPrivateTempDir("security-gate-doctor-test-");
  t.after(() => removePrivateTempDir(root));
  const entrypoint = path.join(root, "plugin ü with spaces.mjs");
  const cwd = path.join(root, "unrelated application");
  await fs.mkdir(cwd);
  await fs.writeFile(entrypoint, code);
  return { entrypoint, cwd, root };
}
function server(result, { malformed = false, hang = false } = {}) {
  return `import {Server} from ${JSON.stringify(sdkServer)};
import {StdioServerTransport} from ${JSON.stringify(sdkTransport)};
import {CallToolRequestSchema} from ${JSON.stringify(sdkTypes)};
const s = new Server({name:'fixture',version:'0.4.0'},{capabilities:{tools:{}}});
s.setRequestHandler(CallToolRequestSchema, async (r) => {
  if(r.params.name !== 'security_gate_status' || r.params.arguments.probe !== true) throw new Error('unexpected request');
  ${hang ? "return new Promise(() => {});" : `return ${JSON.stringify({ structuredContent: result, content: [{ type: "text", text: malformed ? "{}" : JSON.stringify(result) }], isError: result.state !== "ready" })};`}
});
await s.connect(new StdioServerTransport());`;
}

test("shared executor supports bounded interactive protocol IO and cleans up after cancellation", async () => {
  const controller = new AbortController();
  let observed = "";
  const result = await runCommand({ command: process.execPath, args: ["-e", "process.stdin.on('data', b => process.stdout.write(b))"],
    stdinData: "", keepStdinOpen: true, timeoutMs: 2000, signal: controller.signal,
    onInputReady: (write) => write("fixture-message\n"), onStdout: (chunk) => { observed += chunk.toString(); controller.abort(); } });
  assert.equal(observed, "fixture-message\n");
  assert.equal(result.cancelled, true);
  assert.equal(result.timedOut, false);
});

test("shared executor rejects oversized protocol writes and catches observer failures", async () => {
  for (const onInputReady of [(write) => write("x".repeat(65_537)), () => { throw new Error("observer failed"); }]) {
    const result = await runCommand({ command: process.execPath, args: ["-e", "setInterval(()=>{},1000)"],
      stdinData: "", keepStdinOpen: true, timeoutMs: 2000, onInputReady });
    assert.equal(result.cancelled, true);
    assert.equal(result.timedOut, false);
  }
});

test("doctor negotiates MCP and requires matching structured/text fixture evidence", async (t) => {
  const { probePackagedMcp } = await import("../src/doctor.mjs");
  const options = await fixture(t, server(expected));
  const result = await probePackagedMcp(options);
  assert.equal(result.state, "ready");
  assert.equal(result.host_verified, false, "SDK handshake does not verify Cursor loading or policy");
  assert.deepEqual(await fs.readdir(options.cwd), []);
});

test("doctor rejects false-ready, malformed and contradictory evidence", async (t) => {
  const { probePackagedMcp } = await import("../src/doctor.mjs");
  for (const invalid of [{ ...expected, engine_ready: false }, { ...expected, probe_used: false },
    { ...expected, semgrep: null }, { ...expected, self_check: { ...expected.self_check, vulnerable: "pass" } },
    { ...expected, self_check: { ...expected.self_check, ruleset_sha256: "not-a-hash" } }]) {
    const result = await probePackagedMcp(await fixture(t, server(invalid)));
    assert.equal(result.state, "installed_not_ready");
  }
  const contradictory = await probePackagedMcp(await fixture(t, server(expected, { malformed: true })));
  assert.equal(contradictory.state, "installed_not_ready");
  const wrongRules = await probePackagedMcp({ ...await fixture(t, server(expected)), rulesetSha256: "b".repeat(64) });
  assert.equal(wrongRules.state, "installed_not_ready");
});

test("doctor reports early exit promptly, redacts diagnostics, and bounds hanging servers", async (t) => {
  const { probePackagedMcp } = await import("../src/doctor.mjs");
  const start = performance.now();
  const result = await probePackagedMcp({ ...await fixture(t, "process.stderr.write('token=fixture-secret'); process.exit(17)"), timeoutMs: 4000 });
  assert.equal(result.state, "installed_not_ready");
  assert.equal(result.diagnostics.exit_code, 17);
  assert.ok(performance.now() - start < 3500);
  assert.doesNotMatch(JSON.stringify(result), /fixture-secret|security-gate-doctor-test-/);
  assert.match(result.diagnostics.stderr, /REDACTED/);
  const hanging = await probePackagedMcp({ ...await fixture(t, server(expected, { hang: true })), timeoutMs: 500 });
  assert.equal(hanging.state, "installed_not_ready");
  assert.equal(hanging.diagnostics.timed_out, true);
});

test("doctor checks the real MCP entrypoint with missing engine without scanning the application", async (t) => {
  const { probePackagedMcp } = await import("../src/doctor.mjs");
  const options = await fixture(t, "");
  const result = await probePackagedMcp({ ...options, entrypoint: new URL("../../../mcp-server/index.mjs", import.meta.url), env: { PATH: options.root } });
  assert.equal(result.state, "installed_not_ready");
  assert.equal(result.mcp_verified, true);
  assert.equal(result.engine_ready, false);
  assert.deepEqual(await fs.readdir(options.cwd), []);
});

test("doctor rejects malformed protocol and bounded-output overflow without leaving a child", async (t) => {
  const { probePackagedMcp } = await import("../src/doctor.mjs");
  const malformed = await probePackagedMcp({ ...await fixture(t, "console.log('not-json');setInterval(()=>{},1000)"), timeoutMs: 2000 });
  assert.equal(malformed.state, "installed_not_ready");
  assert.equal(malformed.diagnostics.protocol_failed, true);
  const overflow = await probePackagedMcp({ ...await fixture(t, "process.stdout.write('x'.repeat(1100000));setInterval(()=>{},1000)"), timeoutMs: 2000 });
  assert.equal(overflow.state, "installed_not_ready");
  assert.equal(overflow.diagnostics.overflowed, true);
});
