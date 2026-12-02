import fs from "node:fs/promises";
import { confinedPath } from "./storage.mjs";
import { runCommand } from "./execution.mjs";

/** Capability discovery is not readiness. Only absence is converted to unavailable. */
export async function discoverVersion(command, args, cwd) {
  try {
    const result = await runCommand({ command, args, cwd, timeoutMs: 5000, maxOutputBytes: 4096 });
    return result.ok ? result.stdout.trim() || null : null;
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "EACCES") return null;
    throw error;
  }
}

export async function confinedPresence(root, relative, kind) {
  try {
    const stat = await fs.lstat(await confinedPath(root, relative));
    if (!(kind === "directory" ? stat.isDirectory() : stat.isFile())) throw new Error("Expected a confined regular file or directory.");
    return true;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

/** Bounded metadata only; never reads report contents or follows report links. */
export async function listConfinedFiles(root, relative, { maxEntries = 500 } = {}) {
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 5000) throw new Error("Invalid discovery limit.");
  if (!await confinedPresence(root, relative, "directory")) return [];
  const directory = await fs.opendir(await confinedPath(root, relative));
  const files = [];
  for await (const entry of directory) {
    if (!entry.isFile()) throw new Error("Report discovery requires regular files, not links or subdirectories.");
    if (files.length >= maxEntries) throw new Error("Report directory exceeds discovery limit.");
    files.push(entry.name);
  }
  return files.sort();
}
