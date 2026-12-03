import { spawn } from "node:child_process";

/**
 * @typedef {object} CommandRequest
 * @property {string} command
 * @property {string[]} [args]
 * @property {string} [cwd]
 * @property {Record<string, string>} [env]
 * @property {number} [timeoutMs]
 * @property {number} [maxOutputBytes]
 * @property {AbortSignal} [signal]
 * @property {number} [killGraceMs]
 * @property {string} [stdinData]
 * @property {boolean} [keepStdinOpen]
 * @property {boolean} [isolateProcessGroup]
 * @property {boolean} [allowLongRunning] Opt in to the two-hour ceiling used by managed vendor jobs.
 * @property {(pid: number | undefined) => void} [onSpawn]
 * @property {(write: (data: string) => void) => void} [onInputReady]
 * @property {(chunk: Buffer) => void} [onStdout]
 */

const SECRET_PATTERNS = [
  /(?:api[_-]?key|token|secret|password)\s*[=:]\s*[^\s,;]+/gi,
  /Bearer\s+[A-Za-z0-9._~+/=-]+/gi
];

export function redact(value) {
  return SECRET_PATTERNS.reduce((text, expression) => text.replace(expression, (match) => {
    const separator = match.includes(":") ? ":" : match.includes("=") ? "=" : " ";
    return `${match.split(separator, 1)[0]}${separator}[REDACTED]`;
  }), String(value ?? ""));
}

/** Parse machine output before redaction; adapters must redact extracted fields, not JSON syntax. */
export function parseCommandJson(execution) {
  if (execution?.overflowed) throw new ExecutionError("Truncated command output is not valid evidence.");
  const text = Buffer.isBuffer(execution?.stdoutBuffer)
    ? new TextDecoder("utf-8", { fatal: true }).decode(execution.stdoutBuffer)
    : execution?.stdout;
  if (typeof text !== "string") throw new ExecutionError("Command JSON output is unavailable.");
  return JSON.parse(text);
}

export class ExecutionError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "ExecutionError";
    Object.assign(this, details);
  }
}

/** @param {CommandRequest} request */
export async function runCommand({ command, args = [], cwd, env = {}, timeoutMs = 30_000, maxOutputBytes = 1_000_000, signal, killGraceMs = 250, stdinData, keepStdinOpen = false, isolateProcessGroup = true, allowLongRunning = false, onSpawn, onInputReady, onStdout }) {
  if (!command || typeof command !== "string") throw new ExecutionError("An executable command is required.");
  if (!Array.isArray(args) || args.some((arg) => typeof arg !== "string")) throw new ExecutionError("Arguments must be strings.");
  if (typeof allowLongRunning !== "boolean") throw new ExecutionError("Invalid process supervision options.");
  // Ordinary commands stay within five minutes. Only managed vendor jobs may opt in to two hours.
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > (allowLongRunning ? 7_210_000 : 300_000)) throw new ExecutionError("Timeout must be between 1ms and 300000ms.");
  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1) throw new ExecutionError("maxOutputBytes must be positive.");
  if (stdinData !== undefined && (typeof stdinData !== "string" || Buffer.byteLength(stdinData) > 65_536)) throw new ExecutionError("Standard input must be a bounded string.");
  if (typeof isolateProcessGroup !== "boolean" || typeof keepStdinOpen !== "boolean" || (keepStdinOpen && stdinData === undefined)) throw new ExecutionError("Invalid process supervision options.");
  if (onSpawn !== undefined && typeof onSpawn !== "function") throw new ExecutionError("Invalid spawn observer.");
  if ((onStdout !== undefined && typeof onStdout !== "function") ||
      (onInputReady !== undefined && (typeof onInputReady !== "function" || !keepStdinOpen))) throw new ExecutionError("Invalid protocol observer.");

  if (!Number.isSafeInteger(killGraceMs) || killGraceMs < 1 || killGraceMs > 5000) throw new ExecutionError("Invalid termination grace period.");
  if (signal?.aborted) return { ok: false, exitCode: null, signal: null, cancelled: true, timedOut: false, overflowed: false, stdout: "", stderr: "", stdoutBuffer: Buffer.alloc(0), stderrBuffer: Buffer.alloc(0) };

  return new Promise((resolve, reject) => {
    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let done = false;
    let timedOut = false;
    let cancelled = false;
    let overflowed = false;
    let forceTimer;
    let timeout;
    const finish = (callback) => {
      if (done) return;
      done = true;
      clearTimeout(timeout);
      clearTimeout(forceTimer);
      signal?.removeEventListener("abort", abort);
      callback();
    };
    const child = spawn(command, args, {
      cwd,
      env: { PATH: process.env.PATH ?? "", ...env },
      shell: false,
      detached: isolateProcessGroup && process.platform !== "win32",
      stdio: [stdinData === undefined ? "ignore" : "pipe", "pipe", "pipe"]
    });
    const sendSignal = (name) => {
      try {
        if (isolateProcessGroup && process.platform !== "win32" && child.pid) process.kill(-child.pid, name);
        else child.kill(name);
      } catch (error) { if (error.code !== "ESRCH") child.kill(name); }
    };
    const terminate = () => {
      sendSignal("SIGTERM");
      if (!forceTimer) forceTimer = setTimeout(() => sendSignal("SIGKILL"), killGraceMs);
    };
    child.once("exit", () => {
      // A successful direct child must not leave descendants holding its streams open.
      if (isolateProcessGroup && process.platform !== "win32") sendSignal("SIGKILL");
    });
    const append = (chunks, currentBytes, chunk) => {
      const nextBytes = currentBytes + chunk.length;
      if (nextBytes > maxOutputBytes) {
        overflowed = true;
        terminate();
        return currentBytes;
      }
      chunks.push(chunk);
      return nextBytes;
    };
    child.stdout.on("data", (chunk) => {
      stdoutBytes = append(stdoutChunks, stdoutBytes, chunk);
      if (!overflowed && !cancelled) {
        try { onStdout?.(chunk); } catch { cancelled = true; terminate(); }
      }
    });
    child.stderr.on("data", (chunk) => { stderrBytes = append(stderrChunks, stderrBytes, chunk); });
    child.once("error", (/** @type {NodeJS.ErrnoException} */ error) => finish(() => reject(new ExecutionError(redact(error.message), { code: error.code }))));
    child.once("close", (exitCode, exitSignal) => finish(() => {
      const stdoutBuffer = Buffer.concat(stdoutChunks);
      const stderrBuffer = Buffer.concat(stderrChunks);
      resolve({
        ok: exitCode === 0 && !timedOut && !cancelled && !overflowed,
        exitCode,
        signal: exitSignal,
        timedOut,
        cancelled,
        overflowed,
        stdout: redact(stdoutBuffer.toString("utf8")),
        stderr: redact(stderrBuffer.toString("utf8")),
        stdoutBuffer,
        stderrBuffer
      });
    }));
    const abort = () => {
      cancelled = true;
      terminate();
    };
    child.once("spawn", () => {
      try {
        onSpawn?.(child.pid);
        onInputReady?.((data) => {
          if (done || child.stdin.destroyed || typeof data !== "string" || Buffer.byteLength(data) > 65_536 || child.stdin.writableLength > 65_536) {
            throw new ExecutionError("Protocol input is unavailable or exceeds its bound.");
          }
          child.stdin.write(data);
        });
      } catch { cancelled = true; terminate(); }
    });
    if (child.stdin) {
      child.stdin.on("error", () => { if (!done) terminate(); });
      if (keepStdinOpen) child.stdin.write(stdinData);
      else child.stdin.end(stdinData);
    }
    timeout = setTimeout(() => {
      timedOut = true;
      terminate();
    }, timeoutMs);
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
  });
}
