import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir, canonicalRoot } from "./paths.mjs";
import { confinedPath, readConfinedFile } from "./storage.mjs";
import { runCommand } from "./execution.mjs";

const EXCLUDED = new Set([".git", "node_modules", ".security-gate", "dist", "coverage", ".venv"]);
export const SCOPE_LIMITS = Object.freeze({ maxFiles: 5000, maxBytes: 5_000_000, maxTotalBytes: 50_000_000 });
const INVENTORY_LIMIT = 25_000;
const GIT_OPTIONS = ["--no-optional-locks", "--no-replace-objects", "--no-lazy-fetch", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"];
const GIT_ENV = { GIT_NO_LAZY_FETCH: "1", GIT_ALLOW_PROTOCOL: "", GIT_TERMINAL_PROMPT: "0" };

export function validateScopePaths(paths) {
  if (!Array.isArray(paths) || paths.length > INVENTORY_LIMIT || new Set(paths).size !== paths.length ||
    paths.some((file) => typeof file !== "string" || !file || path.isAbsolute(file) || /[\\:\0]/.test(file) ||
      file.split("/").some((part) => !part || part === "." || part === ".."))) throw new Error("Invalid bounded scope path list.");
  return paths;
}
function eligible(file) { return !file.split("/").some((part) => EXCLUDED.has(part)); }
function parts(buffer) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  if (text && !text.endsWith("\0")) throw new Error("Truncated Git scope output.");
  const rows = text ? text.slice(0, -1).split("\0") : [];
  if (rows.length > INVENTORY_LIMIT * 3) throw new Error("Git scope inventory exceeds limit.");
  return rows;
}
function limits(options) {
  const value = Object.fromEntries(Object.keys(SCOPE_LIMITS).map((key) => [key, options[key] ?? SCOPE_LIMITS[key]]));
  for (const [key, maximum] of Object.entries(SCOPE_LIMITS)) {
    if (!Number.isSafeInteger(value[key]) || value[key] < 1 || value[key] > maximum) throw new Error("Invalid scope resource limit.");
  }
  return value;
}
async function git(root, args, runner, maxOutputBytes = 25_000_000) {
  const result = await runner({ command: "git", args: [...GIT_OPTIONS, "-C", root, ...args], cwd: root, env: GIT_ENV, maxOutputBytes });
  if (!result.ok) throw new Error("Git scope query failed; no fallback scope was selected.");
  return result;
}
async function gitWorkspace(root, runner, required = true) {
  let result;
  try { result = await runner({ command: "git", args: [...GIT_OPTIONS, "-C", root, "rev-parse", "--show-toplevel"], cwd: root, env: GIT_ENV, maxOutputBytes: 100_000 }); }
  catch { result = null; }
  if (!result?.ok) {
    let marker = false;
    try { await fs.lstat(path.join(root, ".git")); marker = true; } catch (error) { if (error.code !== "ENOENT") throw error; }
    if (required || marker) throw new Error("Git metadata is unavailable or invalid.");
    return false;
  }
  const top = await canonicalRoot(result.stdoutBuffer.toString("utf8").trimEnd());
  if (top !== root) throw new Error("Choose the Git repository root, not a nested application directory.");
  return true;
}
function indexEntries(buffer) {
  const entries = new Map();
  for (const row of parts(buffer)) {
    const match = /^(\d{6}) ([0-9a-f]{40,64}) ([0-3])\t([\s\S]+)$/.exec(row);
    if (!match) throw new Error("Malformed Git index record.");
    const [, mode, oid, stage, file] = match;
    validateScopePaths([file]);
    const previous = entries.get(file);
    entries.set(file, { mode, oid, conflicted: stage !== "0" || !!previous?.conflicted });
  }
  if (entries.size > INVENTORY_LIMIT) throw new Error("Git index inventory exceeds limit.");
  return entries;
}
function diffEntries(buffer) {
  const tokens = parts(buffer);
  const entries = [];
  for (let i = 0; i < tokens.length;) {
    const status = tokens[i++];
    if (!/^(?:[ACDMRTUXB]|[RC]\d{1,3})$/.test(status)) throw new Error("Malformed Git diff status.");
    let file = tokens[i++];
    let previous;
    if (/^[RC]/.test(status)) { previous = file; file = tokens[i++]; }
    validateScopePaths(previous ? [previous, file] : [file]);
    if (eligible(file)) entries.push({ path: file, status, ...(previous ? { previous_path: previous } : {}) });
  }
  return entries;
}
async function materialize(kind, root, entries, options, read) {
  const bounds = limits(options);
  if (entries.length > INVENTORY_LIMIT) throw new Error("Scope inventory exceeds limit.");
  validateScopePaths(entries.map((entry) => entry.path));
  const directory = await createPrivateTempDir();
  const selected = [], skipped = [];
  let totalBytes = 0;
  try {
    for (const entry of entries) {
      let reason = entry.reason;
      let source;
      if (!reason && !eligible(entry.path)) reason = "excluded_path";
      if (!reason && selected.length >= bounds.maxFiles) reason = "file_limit";
      if (!reason) {
        const content = await read(entry, bounds);
        source = content.source;
        reason = content.reason;
      }
      if (!reason && source.includes(0)) reason = "binary";
      if (!reason && totalBytes + source.length > bounds.maxTotalBytes) reason = "total_size_limit";
      if (reason) { skipped.push({ ...entry, reason }); continue; }
      const target = await confinedPath(directory, entry.path, { createParents: true });
      await fs.writeFile(target, source, { flag: "wx", mode: 0o600 });
      totalBytes += source.length;
      selected.push({ ...entry, hash: crypto.createHash("sha256").update(source).digest("hex"), bytes: source.length });
    }
    return { kind, state: selected.length ? "ready" : "not_run", root: directory, selected, skipped,
      requested_paths: entries.map((entry) => entry.path), limits: bounds, exclusions: [...EXCLUDED],
      cleanup: () => removePrivateTempDir(directory) };
  } catch (error) { await removePrivateTempDir(directory); throw error; }
}
async function readWorkingFile(root, entry, bounds) {
  try {
    const file = await confinedPath(root, entry.path);
    const stat = await fs.lstat(file);
    if (!stat.isFile()) return { reason: "unsupported_type" };
    if (stat.size > bounds.maxBytes) return { reason: "size_limit" };
    return { source: await readConfinedFile(root, entry.path, { maxBytes: bounds.maxBytes }) };
  } catch (error) { return { reason: error.code === "ENOENT" ? "missing" : error.name === "PathBoundaryError" ? "unsafe_path" : "unreadable" }; }
}

export async function materializeStagedScope(root, options = {}) {
  const realRoot = await canonicalRoot(root), runner = options.runner ?? runCommand;
  await gitWorkspace(realRoot, runner);
  const before = (await git(realRoot, ["ls-files", "--stage", "-z"], runner)).stdoutBuffer;
  const index = indexEntries(before);
  const entries = options.paths !== undefined
    ? validateScopePaths(options.paths).map((file) => ({ path: file }))
    : diffEntries((await git(realRoot, ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--name-status", "-z", "--find-renames"], runner)).stdoutBuffer);
  const scope = await materialize("staged", realRoot, entries, options, async (entry, bounds) => {
    const object = index.get(entry.path);
    if (!object) return { reason: entry.status === "D" ? "deleted" : "missing_from_index" };
    if (object.conflicted) return { reason: "unmerged_index" };
    if (object.mode === "120000") return { reason: "symlink" };
    if (object.mode === "160000") return { reason: "submodule" };
    if (!["100644", "100755"].includes(object.mode)) return { reason: "unsupported_type" };
    const sizeText = (await git(realRoot, ["cat-file", "-s", object.oid], runner, 1000)).stdoutBuffer.toString("utf8").trim();
    if (!/^\d+$/.test(sizeText) || !Number.isSafeInteger(Number(sizeText))) throw new Error("Invalid Git object size.");
    if (Number(sizeText) > bounds.maxBytes) return { reason: "size_limit" };
    const source = (await git(realRoot, ["cat-file", "blob", object.oid], runner, bounds.maxBytes + 1)).stdoutBuffer;
    if (source.length !== Number(sizeText)) throw new Error("Git object size mismatch.");
    entry.object_id = object.oid;
    return { source };
  });
  try {
    const after = (await git(realRoot, ["ls-files", "--stage", "-z"], runner)).stdoutBuffer;
    if (!before.equals(after)) throw new Error("Git index changed during scope preparation; rerun the check.");
    return scope;
  } catch (error) { await scope.cleanup(); throw error; }
}

export async function selectChangesScope(root, { runner = runCommand } = {}) {
  const realRoot = await canonicalRoot(root);
  await gitWorkspace(realRoot, runner);
  const tokens = parts((await git(realRoot, ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none"], runner)).stdoutBuffer);
  const entries = [];
  for (let i = 0; i < tokens.length; i++) {
    const record = tokens[i], status = record.slice(0, 2), file = record.slice(3);
    if (!/^[ MADRCUT?!]{2}$/.test(status) || record[2] !== " ") throw new Error("Malformed Git status record.");
    validateScopePaths([file]);
    let previous;
    if (/[RC]/.test(status)) { previous = tokens[++i]; validateScopePaths([previous]); }
    if (eligible(file)) entries.push({ path: file, status, ...(previous ? { previous_path: previous } : {}),
      ...(/U/.test(status) || ["AA", "DD"].includes(status) ? { reason: "unmerged_index" } : /D/.test(status) ? { reason: "deleted" } : {}) });
  }
  return { kind: "changes", state: entries.length ? "ready" : "not_run", paths: entries.map((entry) => entry.path), entries };
}
export async function materializeChangesScope(root, options = {}) {
  const realRoot = await canonicalRoot(root);
  let entries;
  if (options.paths !== undefined) {
    await gitWorkspace(realRoot, options.runner ?? runCommand);
    entries = validateScopePaths(options.paths).map((file) => ({ path: file }));
  } else entries = (await selectChangesScope(realRoot, options)).entries;
  return materialize("changes", realRoot, entries, options, (entry, bounds) => readWorkingFile(realRoot, entry, bounds));
}

export async function materializeWorkspaceScope(root, options = {}) {
  const realRoot = await canonicalRoot(root), runner = options.runner ?? runCommand;
  let entries = [];
  if (options.paths !== undefined) entries = validateScopePaths(options.paths).map((file) => ({ path: file }));
  else if (await gitWorkspace(realRoot, runner, false)) {
    const files = parts((await git(realRoot, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], runner)).stdoutBuffer);
    entries = [...new Set(validateScopePaths([...new Set(files)]))].filter(eligible).sort().map((file) => ({ path: file }));
  } else {
    let visited = 0;
    async function visit(relative = "", depth = 0) {
      if (depth > 64) throw new Error("Workspace directory depth exceeds limit.");
      const target = relative ? await confinedPath(realRoot, relative) : realRoot;
      const directory = await fs.opendir(target);
      for await (const entry of directory) {
        if (++visited > INVENTORY_LIMIT) throw new Error("Workspace inventory exceeds limit.");
        if (EXCLUDED.has(entry.name)) continue;
        const child = relative ? relative + "/" + entry.name : entry.name;
        validateScopePaths([child]);
        if (entry.isDirectory()) await visit(child, depth + 1);
        else entries.push({ path: child });
      }
    }
    await visit();
    entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  }
  return materialize("workspace", realRoot, entries, options, (entry, bounds) => readWorkingFile(realRoot, entry, bounds));
}
