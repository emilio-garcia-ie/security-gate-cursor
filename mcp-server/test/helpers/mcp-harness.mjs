import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ExecutorTransport } from "../../lib/executor-transport.mjs";
import { redact } from "../../../packages/core/src/execution.mjs";
import os from "node:os";
import { CallToolResultSchema, ListToolsRequestSchema, ListToolsResultSchema } from "@modelcontextprotocol/sdk/types.js";

export class McpHarnessError extends Error {
  /** @param {string} message @param {any} options */
  constructor(message, { stderr = "", elapsedMs = 0, cause, ...diagnostics } = {}) {
    super(message, { cause });
    this.name = "McpHarnessError";
    this.stderr = stderr;
    this.elapsedMs = elapsedMs;
    Object.assign(this, diagnostics);
  }
}

function withTimeout(promise, timeoutMs, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${timeoutMs}ms`)), timeoutMs);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** @param {any} options @param {(client: any) => unknown | Promise<unknown>} use */
export async function withMcpHarness({ command = process.execPath, args, cwd, env, timeoutMs = 5_000, maxOutputBytes = 1_000_000, totalTimeoutMs = Math.min(300000, timeoutMs * 4) }, use) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000 || !Number.isSafeInteger(totalTimeoutMs) || totalTimeoutMs < timeoutMs || totalTimeoutMs > 300000 || !Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1 || maxOutputBytes > 5_000_000) throw new Error("Invalid bounded harness options.");
  const startedAt = performance.now();
  const hostEnv = { ...env };
  if (!Object.hasOwn(hostEnv, "SECURITY_GATE_WORKSPACE")) hostEnv.SECURITY_GATE_WORKSPACE = cwd;
  const transport = new ExecutorTransport({ command, args, cwd, env: hostEnv, timeoutMs: totalTimeoutMs, maxOutputBytes });
  const client = new Client({ name: "security-gate-test", version: "0.4.0" });
  let pendingOperation = "initialize", failure, value;
  const pending = new Set();
  let sequence = 0;
  async function request(message, schema, label) {
    const operation = `${++sequence}: ${label}`;
    pending.add(operation);
    pendingOperation = label;
    try { return await withTimeout(client.request(message, schema, { timeout: timeoutMs }), timeoutMs, label); }
    finally { pending.delete(operation); }
  }
  try {
    await withTimeout(client.connect(transport, { timeout: timeoutMs }), timeoutMs, "MCP initialization");
    pendingOperation = "test callback";
    value = await withTimeout(Promise.resolve().then(() => use({
      listTools: () => request({ method: "tools/list", params: {} }, ListToolsResultSchema, "tools/list"),
      callTool: (name, argsForTool = {}) => request({ method: "tools/call", params: { name, arguments: argsForTool } }, CallToolResultSchema, `tools/call ${name}`),
      request: (message, schema) => request(message, schema ?? ListToolsRequestSchema, message.method)
    })), totalTimeoutMs, "MCP test callback");
  } catch (error) {
    failure = error;
  } finally {
    await client.close().catch(() => {});
    await transport.close();
  }
  const result = transport.result;
  if (!failure && (result?.timedOut || result?.overflowed || transport.protocolFailed || transport.spawnFailed)) failure = new Error("MCP execution boundary failed.");
  if (failure) {
    let stderr = redact(result?.stderr ?? "");
    for (const privatePath of [cwd, os.homedir()].filter(Boolean).sort((a, b) => b.length - a.length)) stderr = stderr.split(privatePath).join("[LOCAL_PATH]");
    throw new McpHarnessError(redact(failure.message), { stderr: stderr.slice(0, 4096), elapsedMs: Math.round(performance.now() - startedAt), cause: failure,
      exitCode: result?.exitCode ?? null, signal: result?.signal ?? null, pendingOperation,
      pendingOperations: [...pending], timedOut: result?.timedOut === true || /timed out/i.test(failure.message),
      overflowed: result?.overflowed === true, protocolFailed: transport.protocolFailed === true, spawnFailed: transport.spawnFailed === true });
  }
  return value;
}
