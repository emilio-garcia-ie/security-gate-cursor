import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { canonicalRoot } from "../../core/src/paths.mjs";
import { confinedPath, readConfinedFile, writeJsonAtomically } from "../../core/src/storage.mjs";
import { ARTIFACT_FILES, readArtifact, readArtifactManifest, sha256 } from "./artifact.mjs";
import { validatePayloadManifest, verifyPayloadManifest } from "../../core/src/payload-manifest.mjs";
import { probePackagedMcp } from "./doctor.mjs";

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const LOCK = ".security-gate-install.lock";
const MARKER = ".security-gate-install.json";
const OWNED_FILES = [...ARTIFACT_FILES, "artifact.json", MARKER];

async function inventoryEngine(directory, engine) {
  if (!engine) return null;
  const bytes = await readConfinedFile(directory, engine.manifest, { maxBytes: 8_000_000 });
  if (sha256(bytes) !== engine.manifest_file_sha256) throw new Error("Installed engine manifest changed.");
  const manifest = validatePayloadManifest(JSON.parse(bytes.toString("utf8")));
  if (manifest.manifest_sha256 !== engine.payload_manifest_sha256) throw new Error("Installed engine payload manifest changed.");
  await verifyPayloadManifest({ root: path.join(directory, engine.root), manifest });
  return manifest.manifest_sha256;
}

export async function cursorLocation(installRoot) {
  if (typeof installRoot !== "string" || !path.isAbsolute(installRoot)) throw new Error("An absolute existing Cursor local-plugin directory is required.");
  if ((await fs.lstat(installRoot)).isSymbolicLink()) throw new Error("Install directory cannot be a symbolic link.");
  const root = await canonicalRoot(installRoot);
  if (root === path.parse(root).root || root === await canonicalRoot(os.homedir())) throw new Error("Refusing a broad installation root.");
  return { root, target: await confinedPath(root, "security-gate") };
}

async function owned(directory, target) {
  const { manifest, digest } = await readArtifactManifest(directory);
  const metadata = JSON.parse((await readConfinedFile(directory, MARKER, { maxBytes: 16_000 })).toString("utf8"));
  if (!metadata || !isDeepStrictEqual(Object.keys(metadata).sort(), ["artifact_sha256", "host", "install_id", "installed_at", "name", "schema_version", "target", "version"]) ||
      metadata.schema_version !== 1 || metadata.name !== "security-gate" || metadata.host !== "cursor" || metadata.target !== target ||
      !UUID.test(metadata.install_id ?? "") || metadata.artifact_sha256 !== digest || metadata.version !== manifest.version ||
      typeof metadata.installed_at !== "string" || !Number.isFinite(Date.parse(metadata.installed_at))) throw new Error("Installation ownership cannot be verified.");
  return metadata;
}

/** Hash the entire bounded directory before moving it; reject links/special files and concurrent edits. */
async function inventory(directory, { allowExtra = false } = {}) {
  const { engine } = await readArtifactManifest(directory);
  const engineDigest = await inventoryEngine(directory, engine);
  const records = [];
  let bytes = 0, entries = 0;
  async function walk(relative = "", depth = 0) {
    if (depth > 12) throw new Error("Installation inventory exceeds depth limit.");
    for (const entry of await fs.readdir(path.join(directory, relative), { withFileTypes: true })) {
      if (++entries > 500) throw new Error("Installation inventory exceeds entry limit.");
      const name = relative ? `${relative}/${entry.name}` : entry.name;
      const location = await confinedPath(directory, name);
      const stat = await fs.lstat(location);
      if (stat.isSymbolicLink()) throw new Error("Installation symbolic links are prohibited.");
      if (stat.isDirectory()) {
        const engineDirectory = engine && (name === "engines" || name === "engines/semgrep-macos-arm64" || name === engine.root);
        if (!allowExtra && !engineDirectory && !OWNED_FILES.some((file) => file.startsWith(name + "/"))) throw new Error("Unexpected directory outside installation allowlist.");
        records.push([name, "directory", stat.mode]);
        if (engine && name === engine.root) records.push([name, "verified_engine", engineDigest]);
        else await walk(name, depth + 1);
      } else {
        const engineManifest = engine && name === engine.manifest;
        if (!stat.isFile()) throw new Error("Installation contains a non-regular file.");
        if (!allowExtra && !engineManifest && !OWNED_FILES.includes(name)) throw new Error("Unexpected file outside installation allowlist.");
        const content = await readConfinedFile(directory, name, { maxBytes: 16_000_000 });
        bytes += content.length;
        if (bytes > 64_000_000) throw new Error("Installation inventory exceeds byte limit.");
        records.push([name, "file", stat.mode, content.length, sha256(content)]);
      }
    }
  }
  await walk();
  records.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  return sha256(JSON.stringify(records));
}

async function absent(file) {
  try { await fs.lstat(file); } catch (error) { if (error.code === "ENOENT") return true; throw error; }
  return false;
}
async function acquire(root, operationId, operation) {
  const file = await confinedPath(root, LOCK);
  const handle = await fs.open(file, "wx", 0o600).catch(() => { throw new Error("Installation lock exists or cannot be created. Do not remove stale locks without verified transaction recovery."); });
  const record = { schema_version: 2, operation_id: operationId, operation, pid: process.pid };
  try { await handle.writeFile(JSON.stringify(record)); await handle.sync(); }
  finally { await handle.close(); }
  return async () => {
    const current = JSON.parse((await readConfinedFile(root, LOCK, { maxBytes: 4096 })).toString("utf8"));
    if (!isDeepStrictEqual(current, record)) throw new Error("Installation lock ownership changed; release refused.");
    await fs.unlink(await confinedPath(root, LOCK));
  };
}

async function copyCandidate(directory, artifact, metadata) {
  await fs.mkdir(directory, { mode: 0o700 });
  for (const [relative, bytes] of artifact.files) {
    await fs.writeFile(await confinedPath(directory, relative, { createParents: true }), bytes, { flag: "wx", mode: 0o600 });
  }
  if (artifact.engine) {
    const source = path.join(artifact.root, "engines", "semgrep-macos-arm64");
    const destination = await confinedPath(directory, "engines/semgrep-macos-arm64", { createParents: true });
    await fs.cp(source, destination, { recursive: true, dereference: false, verbatimSymlinks: true, errorOnExist: true });
  }
  await writeJsonAtomically(path.join(directory, MARKER), metadata, { workspaceRoot: directory });
  await readArtifact(directory, { installed: true });
}

async function verify(directory, artifact, probe, metadata, allowNotReady = false) {
  let result;
  try { result = await probe({ entrypoint: path.join(directory, "dist/mcp/index.mjs"), rulesetSha256: artifact.manifest.files["dist/rules/default.yml"].sha256 }); }
  catch { throw new Error("Candidate readiness verification failed."); }
  if (result?.mcp_verified !== true) throw new Error("Candidate MCP verification failed.");
  if (!(allowNotReady && result.state === "installed_not_ready") &&
      (result.state !== "ready" || result.engine_ready !== true)) throw new Error("Candidate is not ready; prior installation must be retained.");
  await readArtifact(directory, { installed: true });
  if (!isDeepStrictEqual(await owned(directory, metadata.target), metadata)) throw new Error("Candidate ownership changed during verification.");
  return result;
}

/** @param {string} operation @param {any} options */
async function mutate(operation, { artifactRoot, installRoot, dryRun = false, probe = probePackagedMcp, checkpoint = () => {} } = {}) {
  const { root, target } = await cursorLocation(installRoot);
  const fresh = operation === "setup";
  if (fresh && !await absent(target)) throw new Error("Installation target already exists; setup never replaces an existing target.");
  const prior = fresh ? null : await owned(target, target);
  const allowExtra = operation === "uninstall";
  const priorInventory = fresh ? null : await inventory(target, { allowExtra });
  const artifact = operation === "uninstall" ? null : await readArtifact(artifactRoot);
  if (operation === "upgrade") {
    if (BigInt(artifact.manifest.version.split(".")[2]) <= BigInt(prior.version.split(".")[2])) throw new Error("Upgrade requires a newer 0.4.x version; use repair for the same release.");
    await readArtifact(target, { installed: true });
  }
  if (operation === "repair" && artifact.manifest.version !== prior.version) throw new Error("Repair requires the same version; use upgrade for a newer release.");
  if (dryRun) return { state: "dry_run", host: "cursor", operation, target, prior_version: prior?.version ?? null, version: artifact?.manifest.version ?? null,
    host_verified: false, next_action: "No files changed and no probe ran. Rerun without --dry-run to perform this operation with a retained backup." };
  const operationId = crypto.randomUUID();
  const transaction = path.join(path.dirname(root), ".security-gate-install-" + operationId);
  const release = await acquire(root, operationId, operation);
  const candidate = path.join(transaction, "candidate"), backup = path.join(transaction, "previous"), failed = path.join(transaction, "failed-candidate");
  const metadata = artifact ? { schema_version: 1, name: "security-gate", host: "cursor", target, install_id: crypto.randomUUID(), version: artifact.manifest.version,
    artifact_sha256: artifact.digest, installed_at: new Date().toISOString() } : null;
  const record = { schema_version: 2, operation_id: operationId, operation, target, prior, candidate: metadata,
    prior_inventory: priorInventory, created_at: new Date().toISOString(), state: "preparing" };
  let backedUp = false, published = false, preserveLock = false, created = false;
  const journal = async (state) => {
    record.state = state;
    await writeJsonAtomically(path.join(transaction, "transaction.json"), record, { workspaceRoot: transaction });
    await checkpoint(state);
  };
  try {
    await fs.mkdir(transaction, { mode: 0o700 }); created = true;
    await journal("preparing");
    if (artifact) { await copyCandidate(candidate, artifact, metadata); await verify(candidate, artifact, probe, metadata, fresh); }
    await journal("prepared");
    if (!fresh) {
      if (!isDeepStrictEqual(await owned(target, target), prior) || await inventory(target, { allowExtra }) !== priorInventory) throw new Error("Installation changed during verification; replacement refused.");
      await fs.rename(await confinedPath(root, "security-gate"), backup); backedUp = true;
      await checkpoint("backup_renamed");
      await journal("backed_up");
    }
    let readiness;
    if (artifact) {
      if (!await absent(target)) throw new Error("Installation target changed; replacement refused.");
      await fs.rename(candidate, target); published = true;
      await checkpoint("candidate_renamed");
      await journal("installed_unverified");
      readiness = await verify(target, artifact, probe, metadata, fresh);
    }
    if (backedUp && (!isDeepStrictEqual(await owned(backup, target), prior) || await inventory(backup, { allowExtra }) !== priorInventory)) throw new Error("Backup changed during verification.");
    await journal("committed");
    return { ...readiness, state: artifact ? readiness.state : "uninstalled", host: "cursor", operation, host_verified: false,
      target, version: artifact?.manifest.version ?? prior.version, ...(backedUp ? { backup_directory: backup } : {}), recovery_directory: transaction,
      ...(artifact ? { artifact_sha256: artifact.digest } : {}),
      next_action: artifact ? (readiness.state === "ready" ? "Local fixture checks passed. Reload Cursor and verify host loading. Transaction evidence is retained."
        : "Installation is not ready. Make a supported Semgrep engine available on PATH and rerun doctor. No system software was installed.")
        : "The owned local plugin was moved to the backup directory, not deleted. Reload Cursor. Project policy, reports and other plugins were preserved." };
  } catch (error) {
    try {
      if (backedUp || (fresh && published)) {
        if (backedUp && (!isDeepStrictEqual(await owned(backup, target), prior) || await inventory(backup, { allowExtra }) !== priorInventory)) throw new Error("Backup changed; automatic rollback refused.");
        if (published) {
          if (!isDeepStrictEqual(await owned(target, target), metadata)) throw new Error("Candidate ownership changed; rollback refused.");
          await inventory(target, { allowExtra: true });
          await fs.rename(await confinedPath(root, "security-gate"), failed);
        }
        if (!await absent(target)) throw new Error("Target changed; rollback refused.");
        if (backedUp) await fs.rename(backup, target);
      }
      if (created) {
        record.state = backedUp || published ? "rolled_back" : "failed";
        await writeJsonAtomically(path.join(transaction, "transaction.json"), record, { workspaceRoot: transaction });
      }
    } catch (rollbackError) {
      preserveLock = true;
      throw new Error(`${rollbackError.message} Recovery requires review: ${transaction}`, { cause: error });
    }
    throw new Error(`${error.message} Recovery evidence: ${transaction}`);
  } finally { if (!preserveLock) await release(); }
}

export const upgradeCursor = (options) => mutate("upgrade", options);
export const installCursor = (options) => mutate("setup", options);
export const repairCursor = (options) => mutate("repair", options);
export const uninstallCursor = (options) => mutate("uninstall", options);

function assertDeadOwner(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1) throw new Error("Invalid transaction lock owner.");
  try { process.kill(pid, 0); }
  catch (error) {
    if (error.code === "ESRCH") return;
    throw new Error("Cannot establish that the transaction owner has exited.");
  }
  throw new Error("Transaction owner is still running; recovery of a live operation is refused.");
}

async function inspectRecovery(root, target, transactionDir) {
  const lock = JSON.parse((await readConfinedFile(root, LOCK, { maxBytes: 4096 })).toString("utf8"));
  if (!isDeepStrictEqual(Object.keys(lock).sort(), ["operation", "operation_id", "pid", "schema_version"]) ||
      lock.schema_version !== 2 || !UUID.test(lock.operation_id ?? "") || !["setup", "upgrade", "repair", "uninstall"].includes(lock.operation)) throw new Error("Unknown transaction lock; automatic recovery is refused.");
  assertDeadOwner(lock.pid);
  const expected = await confinedPath(path.dirname(root), ".security-gate-install-" + lock.operation_id);
  if (typeof transactionDir !== "string" || !path.isAbsolute(transactionDir) ||
      (await fs.lstat(transactionDir)).isSymbolicLink() || await fs.realpath(transactionDir) !== expected) throw new Error("Recovery transaction does not match the installation lock.");
  const record = JSON.parse((await readConfinedFile(expected, "transaction.json", { maxBytes: 16_000 })).toString("utf8"));
  if (!isDeepStrictEqual(Object.keys(record).sort(), ["candidate", "created_at", "operation", "operation_id", "prior", "prior_inventory", "schema_version", "state", "target"]) ||
      record.schema_version !== 2 || record.operation_id !== lock.operation_id || record.operation !== lock.operation || record.target !== target ||
      !(record.operation === "setup" ? record.prior === null && record.prior_inventory === null : /^[a-f0-9]{64}$/.test(record.prior_inventory ?? "")) ||
      !["preparing", "prepared", "backed_up", "installed_unverified", "committed", "failed", "rolled_back", "recovered"].includes(record.state)) throw new Error("Invalid recovery transaction record.");
  const backup = await confinedPath(expected, "previous");
  const failed = await confinedPath(expected, "failed-candidate");
  const hasBackup = !await absent(backup), hasTarget = !await absent(target);
  if (record.operation === "setup") {
    if (hasBackup || !record.candidate) throw new Error("Invalid fresh-setup transaction.");
    if (hasTarget) {
      if (!isDeepStrictEqual(await owned(target, target), record.candidate)) throw new Error("Fresh setup target ownership changed.");
      await inventory(target, { allowExtra: true });
      if (record.state === "committed") await readArtifact(target, { installed: true });
      else if (!await absent(failed)) throw new Error("Failed candidate already exists; recovery refused.");
    } else if (record.state === "committed") throw new Error("Committed setup target is missing.");
    return { lock, record, transaction: expected, backup, failed, hasTarget,
      action: record.state === "committed" ? "retain_committed_operation" : hasTarget ? "remove_uncommitted_installation" : "retain_empty_target" };
  }
  if (hasBackup && (!isDeepStrictEqual(await owned(backup, target), record.prior) ||
      await inventory(backup, { allowExtra: record.operation === "uninstall" }) !== record.prior_inventory)) throw new Error("Backup ownership or inventory changed; recovery refused.");
  let action;
  if (record.state === "committed") {
    if (!hasBackup) throw new Error("Committed transaction backup is missing.");
    if (record.operation === "uninstall") {
      if (hasTarget || record.candidate !== null) throw new Error("Uninstalled target changed; recovery refused.");
    } else {
      if (!hasTarget || !isDeepStrictEqual(await owned(target, target), record.candidate)) throw new Error("Committed candidate ownership changed.");
      await readArtifact(target, { installed: true });
    }
    action = "retain_committed_operation";
  } else if (hasBackup) {
    if (hasTarget) {
      if (!record.candidate || !isDeepStrictEqual(await owned(target, target), record.candidate)) throw new Error("Target ownership changed; recovery refused.");
      await inventory(target, { allowExtra: true });
      if (!await absent(failed)) throw new Error("A failed candidate already exists; recovery will not overwrite it.");
    }
    action = "restore_previous_installation";
  } else {
    if (!hasTarget || !isDeepStrictEqual(await owned(target, target), record.prior) ||
        await inventory(target, { allowExtra: record.operation === "uninstall" }) !== record.prior_inventory) throw new Error("Previous installation cannot be verified for recovery.");
    action = "retain_previous_installation";
  }
  return { lock, record, transaction: expected, backup, failed, hasTarget, action };
}

/** Explicit recovery only: never infer paths from PIDs, terminate a process, or run candidate code. */
/** @param {any} options */
export async function recoverCursor({ installRoot, transactionDir, dryRun = false } = {}) {
  const { root, target } = await cursorLocation(installRoot);
  const before = await inspectRecovery(root, target, transactionDir);
  if (dryRun) return { state: "dry_run", host: "cursor", action: before.action, target, host_verified: false, recovery_directory: before.transaction };
  const mutexPath = await confinedPath(root, ".security-gate-recovery.lock");
  const mutex = await fs.open(mutexPath, "wx", 0o600).catch(() => { throw new Error("Recovery lock exists; inspect any interrupted recovery before retrying."); });
  const mutexStat = await mutex.stat();
  try {
    const current = await inspectRecovery(root, target, transactionDir);
    if (!isDeepStrictEqual(current, before)) throw new Error("Transaction changed while acquiring recovery ownership.");
    if (current.action === "remove_uncommitted_installation") await fs.rename(await confinedPath(root, "security-gate"), current.failed);
    if (current.action === "restore_previous_installation") {
      if (current.hasTarget) await fs.rename(await confinedPath(root, "security-gate"), current.failed);
      if (!await absent(target)) throw new Error("Recovery target changed; refusing replacement.");
      await fs.rename(current.backup, target);
    }
    // Preserve a committed state so a crash before lock removal cannot reverse success.
    if (current.record.state !== "committed") current.record.state = "recovered";
    await writeJsonAtomically(path.join(current.transaction, "transaction.json"), current.record, { workspaceRoot: current.transaction });
    const lock = JSON.parse((await readConfinedFile(root, LOCK, { maxBytes: 4096 })).toString("utf8"));
    if (!isDeepStrictEqual(lock, current.lock)) throw new Error("Transaction lock changed during recovery.");
    await fs.unlink(await confinedPath(root, LOCK));
    return { state: "recovered", host: "cursor", action: current.action, target, host_verified: false,
      recovery_directory: current.transaction, next_action: "Recovery ran no plugin or engine code. Inspect retained evidence, run doctor, and reload Cursor before use." };
  } finally {
    await mutex.close();
    const current = await fs.lstat(mutexPath);
    if (current.dev !== mutexStat.dev || current.ino !== mutexStat.ino || !current.isFile()) throw new Error("Recovery lock ownership changed; release refused.");
    await fs.unlink(mutexPath);
  }
}
