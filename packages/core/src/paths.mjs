import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export class PathBoundaryError extends Error {
  constructor(message) {
    super(message);
    this.name = "PathBoundaryError";
  }
}

function isInside(root, target) {
  const relative = path.relative(root, target);
  return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== "..");
}

export async function canonicalRoot(root) {
  if (!root || typeof root !== "string") throw new PathBoundaryError("A workspace root is required.");
  const resolved = await fs.realpath(root);
  const stat = await fs.stat(resolved);
  if (!stat.isDirectory()) throw new PathBoundaryError("The workspace root must be a directory.");
  return resolved;
}

export async function resolveWithinRoot(root, candidate, { allowMissing = false, allowSymlink = false } = {}) {
  const realRoot = await canonicalRoot(root);
  if (!candidate || path.isAbsolute(candidate)) throw new PathBoundaryError("Path must be a non-empty workspace-relative path.");
  const lexical = path.resolve(realRoot, candidate);
  if (!isInside(realRoot, lexical)) throw new PathBoundaryError("Path escapes the workspace root.");
  try {
    const stat = await fs.lstat(lexical);
    if (stat.isSymbolicLink() && !allowSymlink) throw new PathBoundaryError("Symbolic links are not eligible workspace paths.");
    const physical = await fs.realpath(lexical);
    if (!isInside(realRoot, physical)) throw new PathBoundaryError("Resolved path escapes the workspace root.");
    return physical;
  } catch (error) {
    if (error?.code === "ENOENT" && allowMissing) return lexical;
    if (error instanceof PathBoundaryError) throw error;
    throw new PathBoundaryError(`Unable to access workspace path: ${error.message}`);
  }
}

export async function readFileWithinRoot(root, candidate, { maxBytes = 1_000_000 } = {}) {
  const target = await resolveWithinRoot(root, candidate);
  const stat = await fs.stat(target);
  if (!stat.isFile()) throw new PathBoundaryError("Only regular files can be read.");
  if (stat.size > maxBytes) throw new PathBoundaryError(`File exceeds ${maxBytes} byte limit.`);
  return fs.readFile(target);
}

export async function createPrivateTempDir(prefix = "security-gate-") {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  await fs.chmod(dir, 0o700);
  return dir;
}

export async function removePrivateTempDir(dir) {
  if (!dir || !path.basename(dir).startsWith("security-gate-")) {
    throw new PathBoundaryError("Refusing to remove a non-Security-Gate temporary directory.");
  }
  await fs.rm(dir, { recursive: true, force: true });
}
