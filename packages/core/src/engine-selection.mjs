import fs from "node:fs/promises";
import path from "node:path";
import { canonicalRoot } from "./paths.mjs";
import { readConfinedFile } from "./storage.mjs";
import { validatePayloadManifest, verifyPayloadManifest } from "./payload-manifest.mjs";

/** Resolve a reviewed engine bundle; this never searches PATH or downloads a runtime. */
/** @param {{ bundleRoot: string }} options */
export async function resolveBundledSemgrep({ bundleRoot }) {
  const root = await canonicalRoot(bundleRoot);
  const bytes = await readConfinedFile(root, "payload-manifest.json", { maxBytes: 8_000_000 });
  const manifest = validatePayloadManifest(JSON.parse(bytes.toString("utf8")));
  await verifyPayloadManifest({ root: path.join(root, "payload"), manifest });
  const executable = path.join(root, "payload", manifest.executable);
  const stat = await fs.lstat(executable);
  if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o111) === 0) throw new Error("Bundled Semgrep launcher is not executable.");
  return { mode: "bundled", executable, version: "1.176.1", manifest_sha256: manifest.manifest_sha256 };
}

/** Resolve a user-selected external executable without a PATH fallback. */
/** @param {{ executable: string }} options */
export async function resolveExternalSemgrep({ executable }) {
  if (typeof executable !== "string" || !path.isAbsolute(executable) || executable.includes("\0")) throw new Error("External Semgrep requires an explicit absolute executable path.");
  const resolved = await fs.realpath(executable);
  const stat = await fs.stat(resolved);
  if (!stat.isFile() || (stat.mode & 0o111) === 0) throw new Error("External Semgrep path is not executable.");
  return { mode: "external", executable: resolved, version: null, manifest_sha256: null };
}
