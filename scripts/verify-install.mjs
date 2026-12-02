#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../packages/core/src/paths.mjs";
import { runCommand, parseCommandJson } from "../packages/core/src/execution.mjs";
import { readArtifact, sha256 } from "../packages/cli/src/artifact.mjs";

const source = await readArtifact(fileURLToPath(new URL("../dist/cursor/", import.meta.url)));
const root = await createPrivateTempDir("security-gate-install-bundle-");
try {
  const copy = path.join(root, "standalone plugin ü with spaces");
  const application = path.join(root, "unrelated application");
  const localPlugins = path.join(root, "Cursor local plugins");
  const bin = path.join(root, "fixture executables");
  for (const dir of [copy, application, localPlugins, bin]) await fs.mkdir(dir);
  for (const [relative, bytes] of source.files) {
    const file = path.join(copy, relative);
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, bytes);
  }
  await fs.writeFile(path.join(application, ".security-gate.json"), "user-owned-policy-fixture");
  const cli = path.join(copy, "dist/cli/index.mjs");
  const run = (entrypoint, args, env = { PATH: bin }) => runCommand({ command: process.execPath, args: [entrypoint, ...args, "--json"], cwd: application, env, timeoutMs: 10_000 });
  const dry = await run(cli, ["setup", "--host", "cursor", "--install-root", localPlugins, "--dry-run"]);
  assert.equal(dry.exitCode, 0, dry.stderr);
  assert.equal(parseCommandJson(dry).state, "dry_run");
  assert.deepEqual(await fs.readdir(localPlugins), []);
  const installed = await run(cli, ["setup", "--host", "cursor", "--install-root", localPlugins]);
  assert.equal(installed.exitCode, 2, installed.stderr);
  assert.equal(parseCommandJson(installed).state, "installed_not_ready");
  assert.equal(parseCommandJson(installed).mcp_verified, true);
  const target = path.join(localPlugins, "security-gate");
  assert.equal((await readArtifact(target, { installed: true })).digest, source.digest);
  const installedCli = path.join(target, "dist/cli/index.mjs");
  const doctor = await run(installedCli, ["doctor"]);
  assert.equal(doctor.exitCode, 2);
  assert.equal(parseCommandJson(doctor).mcp_verified, true);
  const repeat = await run(cli, ["setup", "--host", "cursor", "--install-root", localPlugins]);
  assert.equal(repeat.exitCode, 2);
  assert.match(parseCommandJson(repeat).error, /already exists/);
  assert.equal(await fs.readFile(path.join(application, ".security-gate.json"), "utf8"), "user-owned-policy-fixture");
  assert.deepEqual(await fs.readdir(application), [".security-gate.json"]);
  // A fake executable proves wiring, not real Semgrep compatibility or Cursor support.
  const fakeEngine = `#!${process.execPath}\nif (process.argv.includes('--version')) { console.log('1.100.0'); }
else { const file = process.argv.at(-1); const vulnerable = file === 'vulnerable.py';
const results = vulnerable ? [{check_id:'security-gate-hardcoded-password',path:file,start:{line:1},extra:{message:'Fixture',severity:'ERROR'}}] : [];
console.log(JSON.stringify({results,errors:[],paths:{scanned:[file]}})); process.exitCode = vulnerable ? 1 : 0; }\n`;
  await fs.writeFile(path.join(bin, "semgrep"), fakeEngine, { mode: 0o700 });
  const fixtureReady = await run(installedCli, ["doctor"]);
  assert.equal(fixtureReady.exitCode, 0, fixtureReady.stdout);
  assert.equal(parseCommandJson(fixtureReady).state, "ready");
  assert.equal(parseCommandJson(fixtureReady).host_verified, false);
  assert.equal(parseCommandJson(fixtureReady).self_check.ruleset_sha256, source.manifest.files["dist/rules/default.yml"].sha256);
  assert.equal((await readArtifact(target, { installed: true })).digest, source.digest);
  const repairDry = await run(cli, ["repair", "--host", "cursor", "--install-root", localPlugins, "--dry-run"]);
  assert.equal(repairDry.exitCode, 0, repairDry.stdout);
  await fs.writeFile(path.join(target, "dist/mcp/index.mjs"), "damaged fixture payload");
  const repaired = await run(cli, ["repair", "--host", "cursor", "--install-root", localPlugins]);
  assert.equal(repaired.exitCode, 0, repaired.stdout);
  assert.equal(await fs.readFile(path.join(parseCommandJson(repaired).backup_directory, "dist/mcp/index.mjs"), "utf8"), "damaged fixture payload");
  assert.equal((await readArtifact(target, { installed: true })).digest, source.digest);
  // Alter version metadata only in a disposable copy to test upgrade wiring, not a new release.
  const pluginFile = path.join(copy, ".cursor-plugin/plugin.json");
  const plugin = JSON.parse(await fs.readFile(pluginFile, "utf8"));
  const nextVersion = "0.4." + (BigInt(plugin.version.split(".")[2]) + 1n);
  const nextPlugin = JSON.stringify({ ...plugin, version: nextVersion });
  await fs.writeFile(pluginFile, nextPlugin);
  const manifest = JSON.parse(await fs.readFile(path.join(copy, "artifact.json"), "utf8"));
  manifest.version = nextVersion;
  manifest.files[".cursor-plugin/plugin.json"] = { bytes: Buffer.byteLength(nextPlugin), sha256: sha256(nextPlugin) };
  await fs.writeFile(path.join(copy, "artifact.json"), JSON.stringify(manifest));
  const upgraded = await run(cli, ["upgrade", "--host", "cursor", "--install-root", localPlugins]);
  assert.equal(upgraded.exitCode, 0, upgraded.stdout);
  assert.equal((await readArtifact(target, { installed: true })).manifest.version, nextVersion);
  assert.equal((await readArtifact(parseCommandJson(upgraded).backup_directory, { installed: true })).digest, source.digest);
  const uninstalled = await run(installedCli, ["uninstall", "--host", "cursor", "--install-root", localPlugins]);
  assert.equal(uninstalled.exitCode, 0, uninstalled.stdout);
  assert.equal(parseCommandJson(uninstalled).state, "uninstalled");
  await assert.rejects(fs.access(target));
  assert.equal((await readArtifact(parseCommandJson(uninstalled).backup_directory, { installed: true })).manifest.version, nextVersion);
  assert.equal(await fs.readFile(path.join(application, ".security-gate.json"), "utf8"), "user-owned-policy-fixture");
  assert.deepEqual(await fs.readdir(application), [".security-gate.json"]);
  console.log("PASS: standalone CLI, fresh install, doctor, repair with damaged-byte backup, versioned upgrade, recoverable uninstall and untouched application. Fake engine/version fixtures only; no real Cursor install or Semgrep validation.");
} finally { await removePrivateTempDir(root); }
