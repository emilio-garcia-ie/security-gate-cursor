import fs from "node:fs/promises";
import { constants } from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import { canonicalRoot, PathBoundaryError } from "./paths.mjs";

function segments(relative) {
  if (typeof relative !== "string" || !relative || path.isAbsolute(relative) || relative.includes("\\") || relative.includes("\0") || relative.split("/").some((part) => !part || part === "." || part === "..")) throw new PathBoundaryError("Expected a confined relative path.");
  return relative.split("/");
}

/** Refuse links in every component, including existing parent directories. */
export async function confinedPath(root, relative, { createParents = false } = {}) {
  let current = await canonicalRoot(root);
  const parts = segments(relative);
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    let stat;
    try { stat = await fs.lstat(current); } catch (error) {
      if (error.code !== "ENOENT") throw error;
      if (i < parts.length - 1 && createParents) {
        await fs.mkdir(current, { mode: 0o700 }).catch((failure) => { if (failure.code !== "EEXIST") throw failure; });
        stat = await fs.lstat(current);
      } else if (i === parts.length - 1) return current;
      else throw error;
    }
    if (stat.isSymbolicLink() || (i < parts.length - 1 && !stat.isDirectory())) throw new PathBoundaryError("Symlink or non-directory in workspace path.");
  }
  return current;
}

export async function readConfinedFile(root, relative, { maxBytes = 8_000_000, optional = false } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 16_000_000) throw new PathBoundaryError("Invalid bounded read limit.");
  let handle;
  try {
    const target = await confinedPath(root, relative);
    const before = await fs.lstat(target);
    if (!before.isFile() || before.size > maxBytes) throw new PathBoundaryError("Expected a bounded regular file.");
    // NONBLOCK prevents a replaced FIFO from blocking before the handle can be checked.
    handle = await fs.open(target, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maxBytes) throw new PathBoundaryError("Expected a bounded regular file.");
    const buffer = Buffer.alloc(maxBytes + 1);
    let size = 0;
    while (size < buffer.length) {
      const { bytesRead } = await handle.read(buffer, size, buffer.length - size, null);
      if (!bytesRead) break;
      size += bytesRead;
    }
    if (size > maxBytes) throw new PathBoundaryError("File exceeds the read limit.");
    return buffer.subarray(0, size);
  } catch (error) {
    if (optional && error.code === "ENOENT") return null;
    throw error;
  } finally { await handle?.close(); }
}

/** Validate before replacement, then exclusively create, sync and rename one sibling file. */
/**
 * @param {string} filePath
 * @param {unknown} value
 * @param {{ workspaceRoot?: string, validate?: (value: unknown) => void }} [options]
 */
export async function writeJsonAtomically(filePath, value, { workspaceRoot = path.dirname(filePath), validate = () => {} } = {}) {
  validate(value);
  const serialized = JSON.stringify(value, null, 2) + "\n";
  if (Buffer.byteLength(serialized) > 16_000_000) throw new Error("JSON exceeds storage limit.");
  const root = await canonicalRoot(workspaceRoot);
  const relative = path.relative(path.resolve(workspaceRoot), path.resolve(filePath)).split(path.sep).join("/");
  const target = await confinedPath(root, relative, { createParents: true });
  const temporary = path.join(path.dirname(target), "." + path.basename(target) + "." + crypto.randomUUID() + ".tmp");
  let handle;
  try {
    handle = await fs.open(temporary, "wx", 0o600);
    await handle.writeFile(serialized);
    await handle.sync();
    await handle.close(); handle = null;
    await confinedPath(root, relative);
    await fs.rename(temporary, target);
  } finally {
    await handle?.close();
    await fs.rm(temporary, { force: true });
  }
}
