import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ExecutorTransport } from "../../../mcp-server/lib/executor-transport.mjs";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { redact } from "../../core/src/execution.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../../core/src/paths.mjs";

function certificateEnvironment(environment = process.env) {
  const result = {};
  for (const name of ["SSL_CERT_FILE", "SSL_CERT_DIR"]) {
    const value = environment?.[name];
    if (typeof value === "string" && value.length > 0 && value.length <= 4096 && !value.includes("\0")) result[name] = value;
  }
  return result;
}

function decodeReadiness(response) {
  const result = response.structuredContent;
  if (!result || response.content?.length !== 1 || response.content[0].type !== "text" ||
      !isDeepStrictEqual(JSON.parse(response.content[0].text), result)) throw new Error("Contradictory readiness evidence.");
  if (!["ready", "installed_not_ready"].includes(result.state) || result.probe_used !== true || result.mcp_verified !== true ||
      typeof result.engine_ready !== "boolean" || !result.self_check || typeof result.next_action !== "string") throw new Error("Invalid readiness contract.");
  if (result.state === "ready" && (response.isError === true || !result.engine_ready ||
      !/^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(result.semgrep ?? "") || result.self_check.safe !== "pass" ||
      result.self_check.vulnerable !== "findings" || !/^[a-f0-9]{64}$/.test(result.self_check.ruleset_sha256 ?? ""))) throw new Error("Incomplete readiness evidence.");
  if (result.state !== "ready" && response.isError !== true) throw new Error("Missing readiness failure signaling.");
  return result;
}

/** Runs only the packaged server's explicit offline fixture probe, never a project scan. */
/** @param {any} options */
export async function probePackagedMcp({ entrypoint, cwd, env, timeoutMs = 45_000, rulesetSha256 } = {}) {
  const started = performance.now();
  const result = { state: "installed_not_ready", engine_ready: false, mcp_verified: false, host_verified: false,
    probe_used: true, semgrep: null, self_check: { safe: "not_run", vulnerable: "not_run", ruleset_sha256: null },
    next_action: "Build or repair the local artifact, then rerun doctor. Cursor loading still requires a separate host check." };
  let temporary, transport;
  let failureStage = null;
  const client = new Client({ name: "security-gate-doctor", version: "0.4.0" });
  try {
    failureStage = "input";
    if (entrypoint instanceof URL) entrypoint = fileURLToPath(entrypoint);
    if (typeof entrypoint !== "string" || !path.isAbsolute(entrypoint)) throw new Error("An absolute packaged entrypoint is required.");
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 45_000) throw new Error("Invalid probe timeout.");
    if (!cwd) temporary = await createPrivateTempDir("security-gate-doctor-");
    failureStage = "transport";
    transport = new ExecutorTransport({ command: process.execPath, args: [entrypoint], cwd: cwd ?? temporary, env: { ...certificateEnvironment(), ...env },
      timeoutMs, maxOutputBytes: 1_000_000 });
    failureStage = "initialize";
    await client.connect(transport, { timeout: Math.min(5000, timeoutMs) });
    failureStage = "readiness_call";
    const response = await client.request({ method: "tools/call", params: { name: "security_gate_status", arguments: { probe: true } } }, CallToolResultSchema, { timeout: timeoutMs });
    failureStage = "readiness_contract";
    const evidence = decodeReadiness(response);
    failureStage = "ruleset_contract";
    if (evidence.state === "ready" && rulesetSha256 !== undefined && evidence.self_check.ruleset_sha256 !== rulesetSha256) throw new Error("Readiness ruleset differs from the artifact.");
    result.state = evidence.state;
    result.engine_ready = evidence.engine_ready;
    result.mcp_verified = true;
    result.semgrep = /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(evidence.semgrep ?? "") ? evidence.semgrep : null;
    result.self_check = {
      safe: ["pass", "unknown", "not_run"].includes(evidence.self_check.safe) ? evidence.self_check.safe : "unknown",
      vulnerable: ["findings", "unknown", "pass", "not_run"].includes(evidence.self_check.vulnerable) ? evidence.self_check.vulnerable : "unknown",
      ruleset_sha256: /^[a-f0-9]{64}$/.test(evidence.self_check.ruleset_sha256 ?? "") ? evidence.self_check.ruleset_sha256 : null
    };
    result.next_action = result.state === "ready"
      ? "Local MCP and engine fixtures passed. Reload Cursor and confirm Security Gate appears in Customize; host loading is not yet verified."
      : "The MCP connection works, but Semgrep did not pass both fixtures. Make a supported engine available on PATH and rerun doctor; no software was installed.";
    failureStage = null;
  } catch {
    // Never promote an absent/malformed result or expose protocol/environment contents.
  } finally {
    await client.close().catch(() => {});
    await transport?.close();
    if (temporary) await removePrivateTempDir(temporary);
  }
  if (transport?.result?.timedOut || transport?.result?.overflowed || transport?.protocolFailed || transport?.spawnFailed) {
    result.state = "installed_not_ready";
    result.engine_ready = false;
    result.next_action = "The packaged probe failed its execution boundary. Inspect diagnostics and rerun doctor after repair.";
  }
  let stderr = redact(transport?.result?.stderr ?? "");
  for (const privatePath of [os.homedir(), cwd, temporary, typeof entrypoint === "string" ? path.dirname(entrypoint) : null].filter(Boolean).sort((a, b) => b.length - a.length)) {
    stderr = stderr.split(privatePath).join("[LOCAL_PATH]");
  }
  result.diagnostics = { exit_code: transport?.result?.exitCode ?? null, signal: transport?.result?.signal ?? null,
    timed_out: transport?.result?.timedOut === true, overflowed: transport?.result?.overflowed === true,
    protocol_failed: transport?.protocolFailed === true, elapsed_ms: Math.round(performance.now() - started), stderr: stderr.slice(0, 4096),
    ...(failureStage ? { failure_stage: failureStage } : {}) };
  return result;
}
