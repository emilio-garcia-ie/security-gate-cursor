import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fixture, ready } from "./helpers/lifecycle-fixture.mjs";
import * as lifecycle from "../src/lifecycle.mjs";

const invoke = (name, options) => {
  assert.equal(typeof lifecycle[name], "function", name + " must be implemented");
  return lifecycle[name](options);
};
async function installed(t) {
  const f = await fixture(t);
  await lifecycle.installCursor({ ...f, probe: async () => ready });
  f.target = await fs.realpath(f.target);
  f.ownerBytes = await fs.readFile(path.join(f.target, ".security-gate-install.json"));
  return f;
}
const owner = async (dir) => JSON.parse(await fs.readFile(path.join(dir, ".security-gate-install.json"), "utf8"));

test("upgrade requires a newer version and preserves the byte-identical previous installation", async (t) => {
  const f = await installed(t), next = await fixture(t, "0.4.1");
  const result = await invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot, probe: async () => ready });
  assert.equal(result.state, "ready");
  assert.equal((await owner(f.target)).version, "0.4.1");
  assert.deepEqual(await fs.readFile(path.join(result.backup_directory, ".security-gate-install.json")), f.ownerBytes);
  assert.equal((await f.readArtifact(result.backup_directory, { installed: true })).manifest.version, "0.4.0");
  await assert.rejects(invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot, probe: async () => ready }), /newer/);
  await assert.rejects(invoke("upgradeCursor", { ...f, probe: async () => ready }), /newer/);
});

test("upgrade failures and engine-not-ready restore the prior installation at the original path", async (t) => {
  for (const failure of ["throw", "missing-engine", "broken-mcp"]) {
    const f = await installed(t), next = await fixture(t, "0.4.1");
    let calls = 0;
    await assert.rejects(invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot, probe: async () => {
      if (++calls === 1) return ready;
      if (failure === "throw") throw new Error("fixture probe failure");
      return { ...ready, state: "installed_not_ready", engine_ready: false, mcp_verified: failure !== "broken-mcp" };
    } }), /verification|ready/);
    assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.ownerBytes);
    assert.equal((await f.readArtifact(f.target, { installed: true })).manifest.version, "0.4.0");
  }
});

test("repair requires the same release and retains damaged bytes in the backup", async (t) => {
  const f = await installed(t), next = await fixture(t, "0.4.1");
  await fs.writeFile(path.join(f.target, "dist/mcp/index.mjs"), "damaged user-visible bytes");
  await fs.unlink(path.join(f.target, "dist/mcp/job-worker.mjs"));
  await assert.rejects(invoke("repairCursor", { ...f, artifactRoot: next.artifactRoot, probe: async () => ready }), /same version/);
  const result = await invoke("repairCursor", { ...f, probe: async () => ready });
  assert.equal(result.state, "ready");
  assert.equal(await fs.readFile(path.join(result.backup_directory, "dist/mcp/index.mjs"), "utf8"), "damaged user-visible bytes");
  await f.readArtifact(f.target, { installed: true });
});

test("lifecycle operations refuse forged ownership, symlinks and unowned targets before probing", async (t) => {
  for (const operation of ["upgradeCursor", "repairCursor", "uninstallCursor"]) {
    const f = await installed(t), next = await fixture(t, "0.4.1");
    const metadata = await owner(f.target);
    metadata.target = path.join(f.root, "unrelated");
    await fs.writeFile(path.join(f.target, ".security-gate-install.json"), JSON.stringify(metadata));
    await assert.rejects(invoke(operation, { ...f, artifactRoot: next.artifactRoot, probe: () => assert.fail("must not execute") }), /ownership/);
    await fs.writeFile(path.join(f.target, ".security-gate-install.json"), f.ownerBytes);
    const binary = path.join(f.target, "dist/mcp/index.mjs");
    await fs.unlink(binary); await fs.symlink(path.join(f.root, "unrelated"), binary);
    await assert.rejects(invoke(operation, { ...f, artifactRoot: next.artifactRoot, probe: () => assert.fail("must not execute") }), /link/i);
  }
});

test("dry-run upgrade repair and uninstall preserve all bytes and never execute", async (t) => {
  const f = await installed(t), next = await fixture(t, "0.4.1");
  const before = await fs.readdir(f.root);
  for (const operation of ["upgradeCursor", "repairCursor", "uninstallCursor"]) {
    const result = await invoke(operation, { ...f, artifactRoot: operation === "upgradeCursor" ? next.artifactRoot : f.artifactRoot,
      dryRun: true, probe: () => assert.fail("dry-run must not execute") });
    assert.equal(result.state, "dry_run");
    assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.ownerBytes);
    assert.deepEqual(await fs.readdir(f.root), before);
  }
});

test("uninstall moves only the owned plugin to a recoverable backup and preserves local evidence", async (t) => {
  const f = await installed(t);
  await fs.mkdir(path.join(f.target, ".security-gate"));
  await fs.writeFile(path.join(f.target, ".security-gate/report.json"), "local report");
  await fs.writeFile(path.join(f.root, ".security-gate.json"), "project policy");
  await fs.mkdir(path.join(f.installRoot, "unrelated-plugin"));
  await fs.writeFile(path.join(f.installRoot, "unrelated-plugin/user.txt"), "unrelated user data");
  const result = await invoke("uninstallCursor", { ...f, probe: () => assert.fail("uninstall never executes a plugin") });
  assert.equal(result.state, "uninstalled");
  await assert.rejects(fs.access(f.target));
  assert.equal(await fs.readFile(path.join(result.backup_directory, ".security-gate/report.json"), "utf8"), "local report");
  assert.deepEqual(await fs.readFile(path.join(result.backup_directory, ".security-gate-install.json")), f.ownerBytes);
  assert.equal(await fs.readFile(path.join(f.root, ".security-gate.json"), "utf8"), "project policy");
  assert.equal(await fs.readFile(path.join(f.installRoot, "unrelated-plugin/user.txt"), "utf8"), "unrelated user data");
});

test("replacement refuses extra files and concurrent changes instead of silently discarding them", async (t) => {
  const f = await installed(t), next = await fixture(t, "0.4.1");
  await fs.writeFile(path.join(f.target, "user.txt"), "user data");
  await assert.rejects(invoke("repairCursor", { ...f, probe: () => assert.fail("unknown files") }), /unexpected|allowlist/);
  await fs.unlink(path.join(f.target, "user.txt"));
  await assert.rejects(invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot, probe: async () => {
    await fs.writeFile(path.join(f.target, "LICENSE"), "concurrent user edit");
    return ready;
  } }), /changed/);
  assert.equal(await fs.readFile(path.join(f.target, "LICENSE"), "utf8"), "concurrent user edit");
  assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.ownerBytes);
});

test("fault after the backup rename restores the prior bytes before returning an error", async (t) => {
  const f = await installed(t), next = await fixture(t, "0.4.1");
  await assert.rejects(invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot, probe: async () => ready,
    checkpoint: (phase) => { if (phase === "backed_up") throw new Error("fixture interruption"); } }), /interruption/);
  assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.ownerBytes);
});

test("probe-time ownership or backup changes cannot be committed as successful upgrades", async (t) => {
  const f = await installed(t), next = await fixture(t, "0.4.1");
  await assert.rejects(invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot, probe: async ({ entrypoint }) => {
    const marker = path.join(path.dirname(path.dirname(path.dirname(entrypoint))), ".security-gate-install.json");
    const metadata = JSON.parse(await fs.readFile(marker, "utf8"));
    await fs.writeFile(marker, JSON.stringify({ ...metadata, target: "wrong-target" }));
    return ready;
  } }), /ownership/);
  assert.deepEqual(await fs.readFile(path.join(f.target, ".security-gate-install.json")), f.ownerBytes);
  let transaction, calls = 0;
  await assert.rejects(invoke("upgradeCursor", { ...f, artifactRoot: next.artifactRoot,
    checkpoint: async (phase) => {
      if (phase === "backed_up") {
        const lock = JSON.parse(await fs.readFile(path.join(f.installRoot, ".security-gate-install.lock"), "utf8"));
        transaction = path.join(f.root, ".security-gate-install-" + lock.operation_id);
      }
    }, probe: async () => {
      if (++calls === 2) await fs.writeFile(path.join(transaction, "previous/LICENSE"), "concurrent backup edit");
      return ready;
    } }), /Backup changed/);
  assert.equal(await fs.readFile(path.join(transaction, "previous/LICENSE"), "utf8"), "concurrent backup edit");
  await fs.access(path.join(f.installRoot, ".security-gate-install.lock"));
});
