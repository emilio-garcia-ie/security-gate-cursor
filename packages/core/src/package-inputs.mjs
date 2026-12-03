import { readConfinedFile } from "./storage.mjs";
import { OSV_ECOSYSTEMS } from "./intelligence.mjs";

/**
 * Readers for the Python and Rust inputs of the malicious-package check. Both are deliberately narrow: an input
 * they do not fully understand is reported as unsupported or skipped, never guessed at.
 */

const REQUIREMENT = /^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.!+_-]*)$/;
const CRATES_IO_SOURCES = new Set(["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]);
const MAX_LINES = 100_000;
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const order = (a, b) => compare(a.name, b.name) || compare(a.version, b.version);
const blocked = (error) => ({ state: "blocked", packages: [], skipped: [], local: [], error });
const settled = (packages, skipped, local = []) => ({ state: skipped.length ? "partial" : packages.length ? "completed" : "not_run", packages: packages.sort(order), skipped, local });

/**
 * Parse a requirements.txt made of exact pins (`name==version`), comments and blank lines. Every other line
 * (a range, an include, a URL, an option, an inline comment, a marker) is skipped and makes the input partial.
 * Names are normalised the way PyPI does (PEP 503). Line contents are never echoed: a URL may hold a credential.
 * @param {string} text
 */
export function parseRequirements(text) {
  if (typeof text !== "string") return blocked("requirements.txt is not text.");
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  if (lines.length > MAX_LINES) return blocked("requirements.txt exceeds the line limit.");
  const packages = [], skipped = [], seen = new Set();
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const match = REQUIREMENT.exec(line);
    const name = match ? match[1].toLowerCase().replace(/[-_.]+/g, "-") : "";
    if (!match || !OSV_ECOSYSTEMS.PyPI.name.test(name) || !OSV_ECOSYSTEMS.PyPI.version.test(match[2])) { skipped.push({ line: index + 1, reason: "not_an_exact_pin" }); return; }
    if (seen.has(name + "@" + match[2])) return;
    seen.add(name + "@" + match[2]);
    packages.push({ ecosystem: "pypi", name, version: match[2], direct: true, line: index + 1 });
  });
  return settled(packages, skipped);
}

/**
 * Parse the `[[package]]` entries of a Cargo.lock. A crates.io `source` is a registry package; an entry without a
 * source is the project's own code (a path or workspace member); a git or other-registry source is third-party code
 * this check cannot look up, so it is skipped. Anything outside the format Cargo writes makes the lock malformed.
 * @param {string} text
 */
export function parseCargoLock(text) {
  if (typeof text !== "string") return blocked("Cargo.lock is not text.");
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  if (lines.length > MAX_LINES) return blocked("Cargo.lock exceeds the line limit.");
  const malformed = blocked("Cargo.lock is malformed or uses an unsupported format.");
  const entries = [];
  let section = "top", current = null, inArray = false;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index].trim();
    if (inArray) {
      const item = /^"([^"\\]*)",?$/.exec(line);
      if (line === "]") inArray = false;
      else if (item && current) current.dependencies.push(item[1]);
      else if (!item) return malformed;
      continue;
    }
    if (!line || line.startsWith("#")) continue;
    if (line === "[[package]]") { section = "package"; current = { line: index + 1, dependencies: [] }; entries.push(current); continue; }
    // Older locks end with [metadata] (checksums) and locks may list [[patch.unused]]; neither names a used package.
    if (/^\[\[?[A-Za-z0-9_.-]+\]\]?$/.test(line)) { section = "other"; current = null; continue; }
    if (section === "top") {
      const version = /^version = (\d+)$/.exec(line);
      if (!version || Number(version[1]) < 1 || Number(version[1]) > 4) return malformed;
      continue;
    }
    if (section === "other") { if (/= \[$/.test(line)) inArray = true; continue; }
    const field = /^(name|version|source|checksum) = "([^"\\]*)"$/.exec(line);
    if (field) {
      if (Object.hasOwn(current, field[1])) return malformed;
      current[field[1]] = field[2];
    } else if (line === "dependencies = [") inArray = true;
    else if (line !== "dependencies = []") return malformed;
  }
  if (inArray || !entries.length || entries.length > 20_000) return malformed;
  const identity = OSV_ECOSYSTEMS["crates.io"];
  const packages = [], skipped = [], local = [], directNames = new Set(), directExact = new Set();
  for (const entry of entries) {
    if (typeof entry.name !== "string" || typeof entry.version !== "string") return malformed;
    if (entry.source !== undefined) continue;
    local.push({ name: entry.name, line: entry.line });
    for (const dependency of entry.dependencies) {
      const [name, version] = dependency.split(" ");
      if (version) directExact.add(name + "@" + version); else directNames.add(name);
    }
  }
  for (const entry of entries) {
    if (entry.source === undefined) continue;
    if (!CRATES_IO_SOURCES.has(entry.source)) { skipped.push({ line: entry.line, reason: entry.source.startsWith("git+") ? "git_source" : "unsupported_registry" }); continue; }
    if (!identity.name.test(entry.name) || !identity.version.test(entry.version)) { skipped.push({ line: entry.line, reason: "unsupported_or_inexact_package" }); continue; }
    packages.push({ ecosystem: "cargo", name: entry.name, version: entry.version, direct: directNames.has(entry.name) || directExact.has(entry.name + "@" + entry.version), line: entry.line });
  }
  return settled(packages, skipped, local);
}

/** Read a workspace file: its text, `null` when it does not exist, or `undefined` when it is unreadable or unsafe. */
async function readText(root, name) {
  try {
    const bytes = await readConfinedFile(root, name, { optional: true, maxBytes: 4_000_000 });
    return bytes === null ? null : new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) { return error?.code === "ENOENT" ? null : undefined; }
}

/**
 * Read the Python input. `present: false` means the workspace has no Python dependency declaration at all.
 * A project that declares dependencies some other way (for example only pyproject.toml) is present but unsupported.
 */
export async function readPythonRequirements(root) {
  const path = "requirements.txt";
  const text = await readText(root, path);
  if (text === undefined) return { present: true, path, ...blocked("requirements.txt is unreadable, unsafe or not UTF-8.") };
  if (text !== null) return { present: true, path, ...parseRequirements(text) };
  for (const other of ["pyproject.toml", "Pipfile", "poetry.lock", "uv.lock"]) {
    if (await readText(root, other) !== null) return { present: true, path, ...blocked(`${other} was found without a requirements.txt. Only a requirements.txt with exact pins (name==version) is supported, so no Python package was checked.`) };
  }
  return { present: false, path, ...blocked("No Python dependency declaration was found.") };
}

/** Read the Rust input. A Cargo.toml without a Cargo.lock is present but unsupported: versions are never resolved here. */
export async function readCargoLock(root) {
  const path = "Cargo.lock";
  const text = await readText(root, path);
  if (text === undefined) return { present: true, path, ...blocked("Cargo.lock is unreadable, unsafe or not UTF-8.") };
  if (text !== null) return { present: true, path, ...parseCargoLock(text) };
  if (await readText(root, "Cargo.toml") !== null) return { present: true, path, ...blocked("Cargo.toml was found without a Cargo.lock. Exact versions come only from Cargo.lock, so no Rust package was checked.") };
  return { present: false, path, ...blocked("No Rust dependency declaration was found.") };
}
