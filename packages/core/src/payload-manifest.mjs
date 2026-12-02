import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { canonicalRoot } from "./paths.mjs";
import { isObject } from "./intelligence.mjs";

const SHA256 = /^[a-f0-9]{64}$/;
const LIMITS = Object.freeze({ entries: 10_000, fileBytes: 512_000_000, totalBytes: 512_000_000, depth: 24 });

/** @typedef {{ path: string, type: "file", bytes: number, mode: number, sha256: string } | { path: string, type: "symlink", target: string }} PayloadEntry */
/** @typedef {{ schema_version: 1, platform: "darwin-arm64", executable: string, entries: PayloadEntry[], total_bytes: number, manifest_sha256: string }} PayloadManifest */

/** @param {string} file */
async function hashFile(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(file, { highWaterMark: 1_048_576 });
    stream.on("data", (chunk) => hash.update(chunk));
    stream.once("error", reject);
    stream.once("end", () => resolve(hash.digest("hex")));
  });
}

/** @param {string} relative */
function safeRelative(relative) {
  return typeof relative === "string" && relative.length > 0 && relative.length <= 1024 && !relative.includes("\\") && !relative.includes("\0") &&
    !path.posix.isAbsolute(relative) && relative.split("/").every((part) => /^(?!\.\.?$)[A-Za-z0-9_.][A-Za-z0-9._+-]*$/.test(part));
}

/** @param {string} root @param {string} relative */
function within(root, relative) {
  const candidate = path.resolve(root, relative);
  return candidate === root || candidate.startsWith(root + path.sep);
}

/** Create a streaming, bounded inventory for a payload that has already been assembled. */
/** @param {{ root: string, executable?: string, platform?: string }} options */
/** @returns {Promise<PayloadManifest>} */
export async function createPayloadManifest({ root, executable = "bin/security-gate-semgrep", platform = "darwin-arm64" }) {
  const payloadRoot = await canonicalRoot(root);
  if (platform !== "darwin-arm64" || !safeRelative(executable)) throw new Error("Invalid payload platform or executable path.");
  const entries = [];
  let totalBytes = 0, entryCount = 0;
  async function walk(relative = "", depth = 0) {
    if (depth > LIMITS.depth) throw new Error("Payload exceeds depth limit.");
    const directory = relative ? path.join(payloadRoot, relative) : payloadRoot;
    for (const entry of await fsp.readdir(directory, { withFileTypes: true })) {
      const name = relative ? `${relative}/${entry.name}` : entry.name;
      if (!safeRelative(name) || ++entryCount > LIMITS.entries) throw new Error("Payload contains an unsafe or excessive entry.");
      const location = path.join(payloadRoot, name);
      const stat = await fsp.lstat(location);
      if (stat.isDirectory()) { await walk(name, depth + 1); continue; }
      if (stat.isFile()) {
        if (stat.size > LIMITS.fileBytes || (totalBytes += stat.size) > LIMITS.totalBytes) throw new Error("Payload exceeds reviewed size limits.");
        entries.push({ path: name, type: "file", bytes: stat.size, mode: stat.mode & 0o777, sha256: await hashFile(location) });
        continue;
      }
      if (stat.isSymbolicLink()) {
        const target = await fsp.readlink(location);
        if (!target || path.isAbsolute(target) || target.includes("\0") || !within(payloadRoot, path.join(path.dirname(name), target))) throw new Error("Payload symbolic link escapes its root.");
        entries.push({ path: name, type: "symlink", target });
        continue;
      }
      throw new Error("Payload contains an unsupported special file.");
    }
  }
  await walk();
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const launcher = entries.find((entry) => entry.path === executable);
  if (!launcher || launcher.type !== "file" || (launcher.mode & 0o111) === 0) throw new Error("Payload launcher is missing or not executable.");
  const manifest = { schema_version: 1, platform, executable, entries, total_bytes: totalBytes };
  return /** @type {PayloadManifest} */ ({ ...manifest, manifest_sha256: crypto.createHash("sha256").update(JSON.stringify(manifest)).digest("hex") });
}

/** @param {unknown} value */
/** @returns {PayloadManifest} */
export function validatePayloadManifest(value) {
  const manifest = isObject(value) ? /** @type {Record<string, unknown>} */ (value) : null;
  const allowed = ["schema_version", "platform", "executable", "entries", "total_bytes", "manifest_sha256"];
  if (!manifest || Object.keys(manifest).length !== allowed.length || Object.keys(manifest).some((key) => !allowed.includes(key))) throw new Error("Invalid payload manifest envelope.");
  const executable = manifest.executable, entries = manifest.entries, totalBytes = manifest.total_bytes, manifestSha256 = manifest.manifest_sha256;
  if (manifest.schema_version !== 1 || manifest.platform !== "darwin-arm64" || typeof executable !== "string" || !safeRelative(executable) || !Array.isArray(entries) || typeof totalBytes !== "number" || !Number.isSafeInteger(totalBytes) || typeof manifestSha256 !== "string" || !SHA256.test(manifestSha256)) throw new Error("Invalid payload manifest envelope.");
  const paths = new Set(); let total = 0; let launcher = false;
  for (const rawEntry of entries) {
    const entry = isObject(rawEntry) ? /** @type {Record<string, unknown>} */ (rawEntry) : null;
    const entryPath = entry?.path;
    if (!entry || typeof entryPath !== "string" || !safeRelative(entryPath) || paths.has(entryPath)) throw new Error("Invalid payload manifest entry.");
    paths.add(entryPath);
    if (entry.type === "file") {
      const bytes = entry.bytes, mode = entry.mode, digest = entry.sha256;
      if (Object.keys(entry).length !== 5 || typeof bytes !== "number" || !Number.isSafeInteger(bytes) || bytes < 0 || bytes > LIMITS.fileBytes || typeof mode !== "number" || !Number.isSafeInteger(mode) || mode < 0 || mode > 0o777 || typeof digest !== "string" || !SHA256.test(digest)) throw new Error("Invalid payload file entry.");
      total += bytes;
      if (entryPath === executable && (mode & 0o111) !== 0) launcher = true;
    } else if (entry.type === "symlink") {
      const target = entry.target;
      if (Object.keys(entry).length !== 3 || typeof target !== "string" || !target || path.isAbsolute(target) || target.includes("\0") || !within("/payload", path.join(path.dirname(entryPath), target))) throw new Error("Invalid payload symlink entry.");
    } else throw new Error("Invalid payload entry type.");
  }
  if (!launcher || total !== totalBytes || total > LIMITS.totalBytes || entries.length > LIMITS.entries) throw new Error("Payload manifest limits or launcher are invalid.");
  const unsigned = { schema_version: 1, platform: "darwin-arm64", executable, entries, total_bytes: totalBytes };
  if (crypto.createHash("sha256").update(JSON.stringify(unsigned)).digest("hex") !== manifestSha256) throw new Error("Payload manifest checksum mismatch.");
  return /** @type {PayloadManifest} */ ({ ...unsigned, manifest_sha256: manifestSha256 });
}

/** Re-inventory a payload and require every byte and confined link to match its manifest. */
/** @param {{ root: string, manifest: unknown }} options */
export async function verifyPayloadManifest({ root, manifest }) {
  const expected = validatePayloadManifest(manifest);
  const actual = await createPayloadManifest({ root, executable: expected.executable, platform: expected.platform });
  if (actual.manifest_sha256 !== expected.manifest_sha256) throw new Error("Payload contents do not match the immutable manifest.");
  return actual;
}
