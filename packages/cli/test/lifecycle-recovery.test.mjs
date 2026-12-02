import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fixture, ready } from "./helpers/lifecycle-fixture.mjs";
import { runCommand, parseCommandJson } from "../../core/src/execution.mjs";
import { fileURLToPath } from "node:url";
import * as lifecycle from "../src/lifecycle.mjs";

async function crash(t, phase, operation = "upgradeCursor") {
  const f = await fixture(t), next = await fixture(t, "0.4.1");
  if (operation !== "installCursor") await lifecycle.installCursor({ ...f, probe: async () => ready });
  const owner = operation === "installCursor" ? null : await fs.readFile(path.join(f.target, ".security-gate-install.json"));
  const source = `import { ${operation} } from ${JSON.stringify(new URL("../src/lifecycle.mjs", import.meta.url).href)};
await ${operation}({installRoot:${JSON.stringify(f.installRoot)},artifactRoot:${JSON.stringify(next.artifactRoot)},
probe:async()=>(${JSON.stringify(ready)}),checkpoint: phase=> { if(phase===${JSON.stringify(phase)}) process.kill(process.pid,'SIGKILL'); }});`;
  const execution = await runCommand({ command: process.execPath, args: ["--input-type=module", "-e", source], cwd: f.root, timeoutMs: 5000 });
  assert.equal(execution.signal, "SIGKILL", execution.stderr);
  const lock = JSON.parse(await fs.readFile(path.join(f.installRoot, ".security-gate-install.lock"), "utf8"));
  return { ...f, owner, lock, transactionDir: path.join(f.root, ".security-gate-install-" + lock.operation_id) };
}
const recover = (options) => {
  assert.equal(typeof lifecycle.recoverCursor, "function", "explicit interrupted-transaction recovery must exist");
  return lifecycle.recoverCursor(options);
};

for (const phase of ["preparing", "prepared", "candidate_renamed", "installed_unverified", "committed"]) {
  test("fresh setup SIGKILL at " + phase + " has an explicit recoverable outcome", async (t) => {
    const f = await crash(t, phase, "installCursor");
    const result = await recover(f);
    assert.equal(result.state, "recovered");
    if (phase === "committed") await f.readArtifact(f.target, { installed: true });
    else await assert.rejects(fs.access(f.target));
    if (["candidate_renamed", "installed_unverified"].includes(phase)) {
      await f.readArtifact(path.join(f.transactionDir, "failed-candidate"), { installed: true });
    }
    await assert.rejects(fs.access(path.join(f.installRoot, ".security-gate-install.lock")));
  });
}

for (const phase of ["prepared", "backup_renamed", "backed_up", "candidate_renamed", "installed_unverified"]) {
  test(`SIGKILL at ${phase} is recoverable without executing the candidate`, async (t) => {
    const f = await crash(t, phase);
    const dry = await recover({ ...f, dryRun: true });
    assert.equal(dry.state, "dry_run");
    await fs.access(path.join(f.installRoot, ".security-gate-install.lock"));
    const result = await recover(f);
    assert.equal(result.state, "recovered");
    assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.owner);
    await f.readArtifact(f.target, { installed: true });
    await assert.rejects(fs.access(path.join(f.installRoot, ".security-gate-install.lock")));
    await assert.rejects(recover(f), /lock/);
  });
}

test("an interrupted uncommitted uninstall restores the plugin instead of completing removal", async (t) => {
  const f = await crash(t, "backed_up", "uninstallCursor");
  assert.equal((await recover(f)).action, "restore_previous_installation");
  assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.owner);
});

test("recovery retains a committed upgrade and a committed uninstall instead of reversing success", async (t) => {
  for (const operation of ["upgradeCursor", "uninstallCursor"]) {
    const f = await crash(t, "committed", operation);
    const result = await recover(f);
    assert.equal(result.state, "recovered");
    if (operation === "upgradeCursor") assert.equal((await f.readArtifact(f.target, { installed: true })).manifest.version, "0.4.1");
    else await assert.rejects(fs.access(f.target));
    assert.deepEqual(await fs.readFile(path.join(f.transactionDir, "previous/.security-gate-install.json")), f.owner);
  }
});

test("recovery refuses live owners, wrong transaction paths, tampered backups and unrelated new targets", async (t) => {
  const f = await crash(t, "backed_up");
  const lockFile = path.join(f.installRoot, ".security-gate-install.lock");
  await fs.writeFile(lockFile, JSON.stringify({ ...f.lock, pid: process.pid }));
  await assert.rejects(recover(f), /live|running/);
  await fs.writeFile(lockFile, JSON.stringify(f.lock));
  await assert.rejects(recover({ ...f, transactionDir: f.root }), /transaction/);
  const backupFile = path.join(f.transactionDir, "previous/LICENSE");
  const bytes = await fs.readFile(backupFile);
  await fs.writeFile(backupFile, "tampered backup");
  await assert.rejects(recover(f), /changed|inventory/);
  await fs.writeFile(backupFile, bytes);
  await fs.mkdir(f.target);
  await fs.writeFile(path.join(f.target, "user.txt"), "new user data");
  await assert.rejects(recover(f));
  assert.equal(await fs.readFile(path.join(f.target, "user.txt"), "utf8"), "new user data");
  await fs.access(lockFile);
});

test("public recover CLI uses the explicit transaction and returns machine-readable recovery evidence", async (t) => {
  const f = await crash(t, "installed_unverified");
  const result = await runCommand({ command: process.execPath, cwd: f.root, timeoutMs: 5000,
    args: [fileURLToPath(new URL("../bin/security-gate.mjs", import.meta.url)), "recover", "--host", "cursor",
      "--install-root", f.installRoot, "--transaction", f.transactionDir, "--json"] });
  assert.equal(result.exitCode, 0, result.stdout);
  assert.equal(parseCommandJson(result).state, "recovered");
  assert.equal(parseCommandJson(result).host_verified, false);
  assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.owner);
});
