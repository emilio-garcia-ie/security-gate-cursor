import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fixture, ready } from "./helpers/lifecycle-fixture.mjs";

test("artifact validation rejects changed bytes, extra files and symlinks", async (t) => {
  const f = await fixture(t);
  await f.readArtifact(f.artifactRoot);
  await fs.writeFile(path.join(f.artifactRoot, ".env"), "fixture-private");
  await assert.rejects(f.readArtifact(f.artifactRoot), /allowlist/);
  await fs.unlink(path.join(f.artifactRoot, ".env"));
  const file = path.join(f.artifactRoot, "dist/mcp/index.mjs");
  await fs.writeFile(file, "changed");
  await assert.rejects(f.readArtifact(f.artifactRoot), /checksum/);
  await fs.unlink(file); await fs.symlink(path.join(f.root, "absent"), file);
  await assert.rejects(f.readArtifact(f.artifactRoot), /link/i);
});

test("v2 artifacts stream-verify a confined bundled engine without weakening the static allowlist", async (t) => {
  const f = await fixture(t, "0.4.0", { engine: true });
  const artifact = await f.readArtifact(f.artifactRoot);
  assert.equal(artifact.manifest.schema_version, 2);
  assert.equal(artifact.engine?.manifest.platform, "darwin-arm64");
  await fs.writeFile(path.join(f.artifactRoot, "engines/semgrep-macos-arm64/payload/fixture.dat"), "tampered");
  await assert.rejects(f.readArtifact(f.artifactRoot), /contents do not match/);
});

test("setup copies and revalidates the v2 engine payload as part of the candidate", async (t) => {
  const f = await fixture(t, "0.4.0", { engine: true });
  const { installCursor } = await import("../src/lifecycle.mjs");
  await installCursor({ ...f, probe: async () => ready });
  const installed = await f.readArtifact(f.target, { installed: true });
  assert.equal(installed.engine?.manifest.platform, "darwin-arm64");
  assert.equal(await fs.readFile(path.join(f.target, "engines/semgrep-macos-arm64/payload/fixture.dat"), "utf8"), "engine fixture");
});

test("repair inventories a v2 engine through its manifest rather than rejecting its payload tree", async (t) => {
  const f = await fixture(t, "0.4.0", { engine: true });
  const { installCursor, repairCursor } = await import("../src/lifecycle.mjs");
  await installCursor({ ...f, probe: async () => ready });
  const repaired = await repairCursor({ ...f, probe: async () => ready });
  assert.equal(repaired.state, "ready");
  assert.equal((await f.readArtifact(f.target, { installed: true })).engine?.manifest.platform, "darwin-arm64");
});

test("setup dry-run validates but writes nothing and never probes", async (t) => {
  const f = await fixture(t);
  const { installCursor } = await import("../src/lifecycle.mjs");
  const before = await fs.readdir(f.root);
  const result = await installCursor({ ...f, dryRun: true, probe: () => assert.fail("dry run cannot execute") });
  assert.equal(result.state, "dry_run");
  assert.deepEqual(await fs.readdir(f.installRoot), []);
  assert.deepEqual(await fs.readdir(f.root), before);
});

test("setup refuses every existing target, including unrelated files, directories and links", async (t) => {
  const { installCursor } = await import("../src/lifecycle.mjs");
  for (const kind of ["file", "directory", "symlink"]) {
    const f = await fixture(t);
    if (kind === "file") await fs.writeFile(f.target, "user data");
    if (kind === "directory") { await fs.mkdir(f.target); await fs.writeFile(path.join(f.target, "user.txt"), "user data"); }
    if (kind === "symlink") await fs.symlink(f.artifactRoot, f.target);
    await assert.rejects(installCursor({ ...f, probe: () => assert.fail("existing target must not execute") }), /already exists|link/i);
    assert.equal((await fs.lstat(f.target)).isSymbolicLink(), kind === "symlink");
    if (kind === "file") assert.equal(await fs.readFile(f.target, "utf8"), "user data");
    if (kind === "directory") assert.equal(await fs.readFile(path.join(f.target, "user.txt"), "utf8"), "user data");
  }
});

test("fresh setup validates staged and final launch locations and writes ownership evidence", async (t) => {
  const f = await fixture(t);
  const { installCursor } = await import("../src/lifecycle.mjs");
  const entrypoints = [];
  const result = await installCursor({ ...f, probe: async ({ entrypoint }) => { entrypoints.push(entrypoint); return ready; } });
  assert.equal(result.state, "ready");
  assert.equal(result.host_verified, false);
  assert.equal(entrypoints.length, 2);
  assert.equal(entrypoints[1], await fs.realpath(path.join(f.target, "dist/mcp/index.mjs")));
  const metadata = JSON.parse(await fs.readFile(path.join(f.target, ".security-gate-install.json"), "utf8"));
  assert.equal(metadata.name, "security-gate");
  assert.match(metadata.artifact_sha256, /^[a-f0-9]{64}$/);
  await f.readArtifact(f.target, { installed: true });
  await assert.rejects(installCursor({ ...f, probe: async () => ready }), /already exists/);
});

test("missing engine stays installed_not_ready; broken MCP never becomes an active install", async (t) => {
  const { installCursor } = await import("../src/lifecycle.mjs");
  const f = await fixture(t);
  const result = await installCursor({ ...f, probe: async () => ({ ...ready, state: "installed_not_ready", engine_ready: false }) });
  assert.equal(result.state, "installed_not_ready");
  await fs.access(f.target);
  const broken = await fixture(t);
  await assert.rejects(installCursor({ ...broken, probe: async () => ({ state: "installed_not_ready", mcp_verified: false }) }), /MCP/);
  await assert.rejects(fs.access(broken.target));
});

test("failed final-location verification removes no project data and retains a recoverable candidate", async (t) => {
  const f = await fixture(t);
  const project = path.join(f.root, "unrelated project");
  await fs.mkdir(project);
  await fs.writeFile(path.join(project, ".security-gate.json"), "user-policy");
  const { installCursor } = await import("../src/lifecycle.mjs");
  let calls = 0;
  await assert.rejects(installCursor({ ...f, probe: async () => ++calls === 1 ? ready : { state: "installed_not_ready", mcp_verified: false } }), /MCP/);
  await assert.rejects(fs.access(f.target));
  assert.equal(await fs.readFile(path.join(project, ".security-gate.json"), "utf8"), "user-policy");
  assert.ok((await fs.readdir(f.root)).some((name) => name.startsWith(".security-gate-install-")));
});

test("setup serializes concurrent attempts and refuses a stale lock without removing it", async (t) => {
  const f = await fixture(t);
  const { installCursor } = await import("../src/lifecycle.mjs");
  const attempts = await Promise.allSettled([1, 2].map(() => installCursor({ ...f, probe: async () => ready })));
  assert.equal(attempts.filter((value) => value.status === "fulfilled").length, 1);
  assert.equal(attempts.filter((value) => value.status === "rejected").length, 1);
  const other = await fixture(t);
  const lock = path.join(other.installRoot, ".security-gate-install.lock");
  await fs.writeFile(lock, "prior transaction");
  await assert.rejects(installCursor({ ...other, probe: () => assert.fail("stale lock must not probe") }), /lock/);
  assert.equal(await fs.readFile(lock, "utf8"), "prior transaction");
});
