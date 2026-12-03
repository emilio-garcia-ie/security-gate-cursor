import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalRoot } from "./paths.mjs";
import { confinedPath, readConfinedFile, writeJsonAtomically } from "./storage.mjs";
import { runCommand } from "./execution.mjs";

const WORKER = fileURLToPath(new URL("./job-worker.mjs", import.meta.url));
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const STATES = new Set(["running", "completed", "failed", "cancelled"]);
function relativeFile(id) {
  if (typeof id !== "string" || !UUID.test(id)) throw new Error("Invalid job ID.");
  return `.security-gate/jobs/${id}.json`;
}
function validate(record) {
  relativeFile(record?.run_id);
  if (record.schema_version !== "1" || !STATES.has(record.state) || record.verdict !== "unknown" ||
    !Number.isSafeInteger(record.owner_pid) || record.owner_pid < 1 || !UUID.test(record.owner_token) ||
    !/^[a-z][a-z0-9_-]{0,63}$/.test(record.operation) || !Number.isFinite(Date.parse(record.started_at)) ||
    !record.logs || typeof record.logs.stdout !== "string" || typeof record.logs.stderr !== "string" ||
    record.logs.stdout.length > 16000 || record.logs.stderr.length > 16000 || Object.keys(record.logs).some((key) => !["stdout", "stderr"].includes(key)) ||
    Object.keys(record).some((key) => !["schema_version", "run_id", "state", "verdict", "operation", "owner_pid", "owner_token", "supervisor_pid", "started_at", "completed_at", "exit_code", "reason", "logs"].includes(key))) {
    throw new Error("Invalid managed job record.");
  }
  if ((record.supervisor_pid !== null && (!Number.isSafeInteger(record.supervisor_pid) || record.supervisor_pid < 1)) ||
    (record.exit_code !== null && !Number.isSafeInteger(record.exit_code)) || typeof record.reason !== "string" ||
    (record.state === "running" ? record.completed_at !== null : !Number.isFinite(Date.parse(record.completed_at))) ||
    (record.state === "completed" && record.exit_code !== 0)) throw new Error("Inconsistent job lifecycle evidence.");
  return record;
}
function pidExists(pid) {
  try { process.kill(pid, 0); return true; } catch (error) { return error.code !== "ESRCH"; }
}

/** Internal execution infrastructure, not an authorization API. No public start tool. */
export function createJobManager() {
  const owned = new Map();
  const ownerToken = crypto.randomUUID();
  let closed = false;
  async function save(root, record) {
    const file = await confinedPath(root, relativeFile(record.run_id), { createParents: true });
    await writeJsonAtomically(file, record, { workspaceRoot: root, validate });
  }
  async function read(workspaceRoot, runId) {
    const record = validate(JSON.parse((await readConfinedFile(workspaceRoot, relativeFile(runId), { maxBytes: 200_000 })).toString("utf8")));
    if (record.run_id !== runId) throw new Error("Job identity mismatch.");
    return record;
  }
  async function start({ workspaceRoot, operation, command, args = [], env = {}, timeoutMs = 30_000, maxOutputBytes = 32_000, longRunning = false }) {
    if (closed) throw new Error("Job manager is closed.");
    if (process.platform === "win32") throw new Error("Managed jobs remain disabled on Windows until process-tree cleanup is validated.");
    if (owned.size >= 1000 || [...owned.values()].filter((entry) => !entry.settled).length >= 8) throw new Error("Managed job limit reached.");
    if (!/^[a-z][a-z0-9_-]{0,63}$/.test(operation ?? "") || typeof command !== "string" || !command ||
      !Array.isArray(args) || args.some((arg) => typeof arg !== "string") ||
      typeof longRunning !== "boolean" || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > (longRunning ? 7_200_000 : 290_000) ||
      !Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1 || maxOutputBytes > 1_000_000 ||
      !env || typeof env !== "object" || Array.isArray(env) || Object.values(env).some((value) => typeof value !== "string")) throw new Error("Invalid bounded job request.");
    const root = await canonicalRoot(workspaceRoot);
    if (closed || owned.size >= 1000 || [...owned.values()].filter((entry) => !entry.settled).length >= 8) throw new Error("Job manager closed or at capacity.");
    const request = JSON.stringify({ command, args, env, cwd: root, timeoutMs, maxOutputBytes, longRunning }) + "\n";
    if (Buffer.byteLength(request) > 65_536) throw new Error("Job request exceeds input limit.");
    const record = { schema_version: "1", run_id: crypto.randomUUID(), state: "running", verdict: "unknown", operation,
      owner_pid: process.pid, owner_token: ownerToken, supervisor_pid: null, started_at: new Date().toISOString(),
      completed_at: null, exit_code: null, reason: "execution_only", logs: { stdout: "", stderr: "" } };
    let initialized;
    const entry = { root, record, controller: new AbortController(), settled: false, done: null,
      ready: new Promise((resolve) => { initialized = resolve; }) };
    // Register before awaiting storage so concurrent starts cannot exceed the cap.
    owned.set(record.run_id, entry);
    try { await save(root, record); } catch (error) { owned.delete(record.run_id); initialized(); throw error; }
    let pidWrite = Promise.resolve();
    entry.done = (async () => {
      let result;
      try {
        const execution = await runCommand({ command: process.execPath, args: [WORKER], cwd: root,
          stdinData: request, keepStdinOpen: true, signal: entry.controller.signal,
          timeoutMs: timeoutMs + 5000, killGraceMs: 1000, maxOutputBytes: 200_000, allowLongRunning: longRunning,
          onSpawn: (pid) => {
            record.supervisor_pid = pid;
            pidWrite = save(root, { ...record }).catch(() => { entry.controller.abort(); });
          } });
        if (entry.controller.signal.aborted || execution.cancelled) result = { state: "cancelled", reason: "cancelled", exit_code: null };
        else if (!execution.ok) result = { state: "failed", reason: execution.timedOut ? "timeout" : "supervisor_failure", exit_code: execution.exitCode };
        else {
          const output = JSON.parse(execution.stdoutBuffer.toString("utf8"));
          if (typeof output.ok !== "boolean") throw new Error("Invalid supervisor output.");
          result = { state: output.ok ? "completed" : "failed", exit_code: output.exitCode ?? null,
            reason: output.timedOut ? "timeout" : output.overflowed ? "output_limit" : output.ok ? "execution_only" : "process_failure",
            logs: { stdout: typeof output.stdout === "string" ? output.stdout.slice(0, 16000) : "", stderr: typeof output.stderr === "string" ? output.stderr.slice(0, 16000) : "" } };
        }
      } catch { result = { state: "failed", reason: "supervisor_failure", exit_code: null }; }
      await pidWrite;
      Object.assign(record, result, { completed_at: new Date().toISOString() });
      try { await save(root, record); } finally { entry.settled = true; }
      return structuredClone(record);
    })();
    // Persistence errors are still returned by wait/cancel; prevent unhandled rejection.
    entry.done.catch(() => {});
    initialized();
    return structuredClone(record);
  }
  async function wait(runId) {
    const entry = owned.get(runId);
    if (!entry?.done) throw new Error("Job is not owned by this manager.");
    return entry.done;
  }
  async function cancel({ workspaceRoot, runId }) {
    const blocked = { state: "blocked", verdict: "unknown", run_id: runId, reason: "No active job owned by this server in this workspace." };
    const entry = owned.get(runId);
    if (!entry || entry.settled || !entry.done || entry.root !== await canonicalRoot(workspaceRoot)) return blocked;
    entry.controller.abort();
    const result = await entry.done;
    return { state: result.state, verdict: "unknown", run_id: runId, reason: result.reason };
  }
  async function recover(workspaceRoot) {
    const root = await canonicalRoot(workspaceRoot);
    let directory;
    try { directory = await confinedPath(root, ".security-gate/jobs"); }
    catch (error) { if (error.code === "ENOENT") return { recovered: [], pending: [] }; throw error; }
    let files;
    try { files = await fs.readdir(directory); } catch (error) { if (error.code === "ENOENT") return { recovered: [], pending: [] }; throw error; }
    if (files.length > 1000) throw new Error("Job recovery inventory exceeds limit.");
    const result = { recovered: [], pending: [] };
    for (const file of files) {
      if (!file.endsWith(".json")) continue;
      const id = file.slice(0, -5);
      const record = await read(root, id);
      if (record.state !== "running" || (owned.get(id)?.root === root && !owned.get(id).settled)) continue;
      // A live PID may be reused or owned by another server. Never signal it or
      // claim recovery; the stdin lease handles real owner death independently.
      if (pidExists(record.owner_pid)) { result.pending.push(id); continue; }
      await save(root, { ...record, state: "failed", reason: "owner_disconnected", completed_at: new Date().toISOString() });
      result.recovered.push(id);
    }
    return result;
  }
  async function close() {
    closed = true;
    for (const entry of owned.values()) if (!entry.settled) entry.controller.abort();
    await Promise.all([...owned.values()].map(async (entry) => { await entry.ready; await entry.done; }));
  }
  return { start, wait, read, cancel, recover, close };
}
