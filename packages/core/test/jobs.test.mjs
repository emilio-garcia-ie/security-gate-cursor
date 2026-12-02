import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import * as core from "../src/index.mjs";

async function eventually(get, message) {
  const deadline = performance.now() + 4000;
  do {
    try { const value = await get(); if (value) return value; } catch (error) { if (error.code !== "ENOENT") throw error; }
    await new Promise((resolve) => setTimeout(resolve, 20));
  } while (performance.now() < deadline);
  assert.fail(message);
}
function alive(pid) { try { process.kill(pid, 0); return true; } catch (error) { if (error.code === "ESRCH") return false; throw error; } }

async function fixture(use) {
  assert.equal(typeof core.createJobManager, "function", "shared managed-job implementation must exist");
  const root = await createPrivateTempDir();
  const manager = core.createJobManager();
  try { await use(manager, root); }
  finally { await manager.close(); await removePrivateTempDir(root); }
}

test("managed jobs persist bounded execution evidence without a security pass", async () => fixture(async (manager, root) => {
  const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath,
    args: ["-e", "process.stdout.write('token=fixture-secret')"] });
  const done = await manager.wait(job.run_id);
  assert.equal(done.state, "completed");
  assert.equal(done.verdict, "unknown");
  assert.match(done.logs.stdout, /REDACTED/);
  assert.doesNotMatch(JSON.stringify(done), /fixture-secret/);
  assert.equal((await manager.read(root, job.run_id)).state, "completed");
  assert.equal(done.exit_code, 0);
}));

test("managed cancellation stops a non-cooperative fixture and rejects repeated or unknown cancellation", async () => fixture(async (manager, root) => {
  const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath,
    args: ["-e", "process.on('SIGTERM',()=>{});setInterval(()=>{},1000)"], timeoutMs: 5000 });
  const cancelled = await manager.cancel({ workspaceRoot: root, runId: job.run_id });
  assert.equal(cancelled.state, "cancelled");
  assert.equal(cancelled.verdict, "unknown");
  assert.equal((await manager.read(root, job.run_id)).state, "cancelled");
  assert.equal((await manager.cancel({ workspaceRoot: root, runId: job.run_id })).state, "blocked");
  assert.equal((await manager.cancel({ workspaceRoot: root, runId: "missing" })).state, "blocked");
}));

test("managed timeouts, overflow and crashes cannot become successful execution", async () => fixture(async (manager, root) => {
  for (const [code, options, expected] of [
    ["setInterval(()=>{},1000)", { timeoutMs: 100 }, "timeout"],
    ["process.stdout.write('x'.repeat(10000))", { maxOutputBytes: 100 }, "output_limit"],
    ["process.exit(7)", {}, "process_failure"]
  ]) {
    const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath, args: ["-e", code], ...options });
    const done = await manager.wait(job.run_id);
    assert.equal(done.state, "failed");
    assert.equal(done.reason, expected);
    assert.equal(done.verdict, "unknown");
    assert.ok(JSON.stringify(done.logs).length < 40000);
  }
}));

test("job paths, workspace ownership, persisted input, and recovery are fail-closed", async () => fixture(async (manager, root) => {
  const other = await createPrivateTempDir();
  try {
    const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath,
      args: ["-e", "setInterval(()=>{},1000)"], timeoutMs: 5000 });
    assert.equal((await manager.cancel({ workspaceRoot: other, runId: job.run_id })).state, "blocked");
    await assert.rejects(manager.read(root, "../../outside"));
    const record = await manager.read(root, job.run_id);
    assert.equal(record.args, undefined);
    assert.equal(record.command, undefined);
    const recovery = await manager.recover(root);
    assert.equal(recovery.recovered.length, 0);
    await manager.cancel({ workspaceRoot: root, runId: job.run_id });
    const file = path.join(root, ".security-gate/jobs", `${job.run_id}.json`);
    await fs.writeFile(file, JSON.stringify({ ...record, owner_pid: 2147483647 }));
    const recovered = await manager.recover(root);
    assert.deepEqual(recovered.recovered, [job.run_id]);
    assert.equal((await manager.read(root, job.run_id)).reason, "owner_disconnected");
    assert.equal(process.kill(process.pid, 0), true);
  } finally { await removePrivateTempDir(other); }
}));

test("closing the owning manager cancels its jobs and forbids new starts", async () => fixture(async (manager, root) => {
  const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath, args: ["-e", "setInterval(()=>{},1000)"] });
  await manager.close();
  assert.equal((await manager.wait(job.run_id)).state, "cancelled");
  await assert.rejects(manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath }));
}));

test("owner SIGKILL closes the lease and stops the running vendor plus its descendant", async () => fixture(async (manager, root) => {
  const owner = fileURLToPath(new URL("./fixtures/job-owner.mjs", import.meta.url));
  const controller = new AbortController();
  let ownerPid;
  const execution = core.runCommand({ command: process.execPath, args: [owner, root], cwd: root,
    timeoutMs: 15000, signal: controller.signal, onSpawn: (pid) => { ownerPid = pid; } });
  try {
    const pids = await eventually(async () => JSON.parse(await fs.readFile(path.join(root, "vendor-pids.json"))), "vendor must really be running");
    const job = await eventually(async () => JSON.parse(await fs.readFile(path.join(root, "owner-job.json"))), "owner must publish its job identity");
    assert.ok(alive(pids.vendor));
    assert.ok(alive(pids.descendant));
    process.kill(ownerPid, "SIGKILL");
    await execution;
    await eventually(() => !alive(pids.vendor) && !alive(pids.descendant), "owner crash must leave no vendor or descendant alive");
    const recovered = await manager.recover(root);
    assert.deepEqual(recovered.recovered, [job.run_id]);
    assert.equal((await manager.read(root, job.run_id)).state, "failed");
  } finally { controller.abort(); await execution; }
}));

test("cancellation reaches an already-running non-cooperative vendor process tree", async () => fixture(async (manager, root) => {
  const vendor = fileURLToPath(new URL("./fixtures/job-vendor.mjs", import.meta.url));
  const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath, args: [vendor, root], timeoutMs: 10000 });
  const pids = await eventually(async () => JSON.parse(await fs.readFile(path.join(root, "vendor-pids.json"))), "vendor must start before cancellation");
  assert.equal((await manager.cancel({ workspaceRoot: root, runId: job.run_id })).state, "cancelled");
  await eventually(() => !alive(pids.vendor) && !alive(pids.descendant), "cancel must stop the entire running fixture tree");
}));

test("a killed supervisor cannot leave its vendor process group alive", async () => fixture(async (manager, root) => {
  const vendor = fileURLToPath(new URL("./fixtures/job-vendor.mjs", import.meta.url));
  const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath, args: [vendor, root], timeoutMs: 10000 });
  const pids = await eventually(async () => JSON.parse(await fs.readFile(path.join(root, "vendor-pids.json"))), "vendor must start before supervisor crash");
  const record = await manager.read(root, job.run_id);
  assert.ok(Number.isSafeInteger(record.supervisor_pid));
  process.kill(record.supervisor_pid, "SIGKILL");
  assert.equal((await manager.wait(job.run_id)).state, "failed");
  await eventually(() => !alive(pids.vendor) && !alive(pids.descendant), "supervisor crash must not orphan its process group");
}));

test("job writes and recovery refuse symlinks and malformed records before executing", async () => fixture(async (manager, root) => {
  const outside = await createPrivateTempDir();
  try {
    await fs.symlink(outside, path.join(root, ".security-gate"));
    await assert.rejects(manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath, args: ["-e", "process.exit(0)"] }));
    await assert.rejects(manager.recover(root));
    assert.deepEqual(await fs.readdir(outside), []);
  } finally { await removePrivateTempDir(outside); }
}));

test("recovery leaves live-owner and invalid records untouched instead of trusting stored PIDs", async () => fixture(async (manager, root) => {
  const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath, args: ["-e", "process.exit(0)"] });
  const record = await manager.wait(job.run_id);
  const file = path.join(root, ".security-gate/jobs", `${job.run_id}.json`);
  const live = { ...record, state: "running", completed_at: null, owner_pid: process.pid };
  await fs.writeFile(file, JSON.stringify(live));
  assert.deepEqual((await manager.recover(root)).pending, [job.run_id]);
  assert.equal(await fs.readFile(file, "utf8"), JSON.stringify(live));
  await fs.writeFile(file, JSON.stringify({ ...live, schema_version: "future" }));
  await assert.rejects(manager.recover(root));
  assert.ok(alive(process.pid));
}));
