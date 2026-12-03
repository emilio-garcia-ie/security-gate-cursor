// Internal supervisor. The open stdin pipe is an ownership lease, not user input.
import { runCommand } from "./execution.mjs";

const controller = new AbortController();
let ownerGone = false;
const ownerDisconnected = () => { ownerGone = true; controller.abort(); };
process.stdin.on("end", ownerDisconnected);
process.stdin.on("error", ownerDisconnected);
process.stdout.on("error", ownerDisconnected);
process.on("SIGTERM", () => controller.abort());
process.on("SIGINT", () => controller.abort());

try {
  const request = await new Promise((resolve, reject) => {
    let bytes = "";
    const timer = setTimeout(() => reject(new Error("Missing job request.")), 5000);
    const finish = (callback) => { clearTimeout(timer); process.stdin.off("data", receive); callback(); };
    const receive = (chunk) => {
      bytes += chunk.toString("utf8");
      if (Buffer.byteLength(bytes) > 65_536) return finish(() => reject(new Error("Oversized job request.")));
      if (!bytes.endsWith("\n")) return;
      finish(() => { try { resolve(JSON.parse(bytes)); } catch { reject(new Error("Invalid job request.")); } });
    };
    process.stdin.on("data", receive);
  });
  const execution = await runCommand({ command: request.command, args: request.args, cwd: request.cwd,
    env: request.env, timeoutMs: request.timeoutMs, maxOutputBytes: request.maxOutputBytes,
    signal: controller.signal, isolateProcessGroup: false, allowLongRunning: request.longRunning === true });
  const output = { ok: execution.ok, exitCode: execution.exitCode, cancelled: execution.cancelled,
    timedOut: execution.timedOut, overflowed: execution.overflowed,
    stdout: execution.stdout.slice(0, 16000), stderr: execution.stderr.slice(0, 16000) };
  if (!ownerGone) await new Promise((resolve) => process.stdout.write(JSON.stringify(output), resolve));
} catch {
  if (!ownerGone) await new Promise((resolve) => process.stdout.write(JSON.stringify({ ok: false, reason: "supervisor_failure" }), resolve));
} finally {
  // With no owner, there is nobody left to reap this isolated process group.
  // The worker and vendor inherit one group; never consult a persisted PID.
  if (ownerGone && process.platform !== "win32") {
    try { process.kill(-process.pid, "SIGKILL"); } catch { /* Not a group leader: refuse to signal any other group. */ }
  }
  process.exit(0);
}
