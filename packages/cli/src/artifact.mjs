import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { canonicalRoot } from "../../core/src/paths.mjs";
import { readConfinedFile } from "../../core/src/storage.mjs";
import { validatePayloadManifest, verifyPayloadManifest } from "../../core/src/payload-manifest.mjs";

export const LEGACY_ARTIFACT_FILES = Object.freeze([
  ".cursor-plugin/plugin.json", "LICENSE", "dist/cli/index.mjs", "dist/mcp/index.mjs", "dist/mcp/job-worker.mjs",
  "dist/rules/default.yml", "hooks/hooks.json", "hooks/session-hint.mjs", "mcp.json",
  "rules/onboarding-and-keys.mdc", "rules/security-planning.mdc", "rules/security.mdc", "rules/supply-chain.mdc",
  "skills/security-gate/SKILL.md"
].sort());
export const ARTIFACT_FILES = Object.freeze([...LEGACY_ARTIFACT_FILES,
  "commands/check-agent-setup.md", "commands/check-changes.md", "commands/check-dependencies.md", "commands/recheck.md", "commands/show-report.md", "commands/doctor.md"
].sort());
const ENGINE_ROOT = "engines/semgrep-macos-arm64";
export const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
export const MCP_CONFIG = { mcpServers: { "security-gate": { command: "node", args: ["${CURSOR_PLUGIN_ROOT}/dist/mcp/index.mjs"], cwd: "${CURSOR_PLUGIN_ROOT}", env: { SECURITY_GATE_WORKSPACE: "${workspaceFolder}" } } } };

/** Read the bounded manifest separately so repair can identify missing/damaged payload files. */
export async function readArtifactManifest(directory) {
  if ((await fs.lstat(directory)).isSymbolicLink()) throw new Error("Artifact root cannot be a symbolic link.");
  const root = await canonicalRoot(directory);
  const manifestBytes = await readConfinedFile(root, "artifact.json", { maxBytes: 64_000 });
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  const v1 = manifest.schema_version === 1 && isDeepStrictEqual(Object.keys(manifest).sort(), ["files", "name", "schema_version", "version"]);
  const v2 = manifest.schema_version === 2 && isDeepStrictEqual(Object.keys(manifest).sort(), ["engine", "files", "name", "schema_version", "version"]);
  const validLayout = v2 ? isDeepStrictEqual(Object.keys(manifest.files ?? {}).sort(), ARTIFACT_FILES) :
    [ARTIFACT_FILES, LEGACY_ARTIFACT_FILES].some((layout) => isDeepStrictEqual(Object.keys(manifest.files ?? {}).sort(), layout));
  if ((!v1 && !v2) || manifest.name !== "security-gate" || !/^0\.4\.\d+$/.test(manifest.version ?? "") ||
      !validLayout) throw new Error("Invalid artifact manifest or file allowlist.");
  for (const record of Object.values(manifest.files)) {
    if (!record || !isDeepStrictEqual(Object.keys(record).sort(), ["bytes", "sha256"]) || !Number.isSafeInteger(record.bytes) ||
        record.bytes < 0 || record.bytes > 16_000_000 || !/^[a-f0-9]{64}$/.test(record.sha256 ?? "")) throw new Error("Invalid artifact file record.");
  }
  let engine = null;
  if (v2) {
    const candidate = manifest.engine;
    if (!candidate || !isDeepStrictEqual(Object.keys(candidate).sort(), ["manifest", "manifest_file_sha256", "payload_manifest_sha256", "platform", "root"]) ||
      candidate.platform !== "darwin-arm64" || candidate.root !== `${ENGINE_ROOT}/payload` || candidate.manifest !== `${ENGINE_ROOT}/payload-manifest.json` ||
      !/^[a-f0-9]{64}$/.test(candidate.manifest_file_sha256 ?? "") || !/^[a-f0-9]{64}$/.test(candidate.payload_manifest_sha256 ?? "")) throw new Error("Invalid bundled engine descriptor.");
    engine = structuredClone(candidate);
  }
  return { root, manifest, manifestBytes, digest: sha256(manifestBytes), engine };
}

/** Checks integrity, not publisher authenticity. Only use artifacts from a trusted local build. */
export async function readArtifact(directory, { installed = false } = {}) {
  const { root, manifest, manifestBytes, engine } = await readArtifactManifest(directory);
  const payloadFiles = Object.keys(manifest.files).sort();
  const legacy = isDeepStrictEqual(payloadFiles, LEGACY_ARTIFACT_FILES);
  const allowed = [...payloadFiles, "artifact.json", ...(installed ? [".security-gate-install.json"] : [])];
  let count = 0;
  async function inspect(relative = "") {
    for (const entry of await fs.readdir(path.join(root, relative), { withFileTypes: true })) {
      const name = relative ? `${relative}/${entry.name}` : entry.name;
      const enginePath = engine && (name === "engines" || name === ENGINE_ROOT || name.startsWith(ENGINE_ROOT + "/"));
      const engineLink = engine && name.startsWith(engine.root + "/");
      if (!enginePath && ++count > 100) throw new Error("Artifact exceeds its allowlist bound.");
      if (entry.isSymbolicLink()) {
        if (!engineLink) throw new Error("Artifact symbolic links are prohibited outside the verified engine payload.");
        continue;
      }
      if (entry.isDirectory() && (allowed.some((file) => file.startsWith(name + "/")) || enginePath)) await inspect(name);
      else if (!entry.isFile() || (!allowed.includes(name) && !enginePath)) throw new Error("Artifact contains a file outside the allowlist.");
    }
  }
  await inspect();
  const files = new Map();
  let total = 0;
  for (const relative of payloadFiles) {
    const bytes = await readConfinedFile(root, relative, { maxBytes: 16_000_000 });
    total += bytes.length;
    if (total > 40_000_000) throw new Error("Artifact exceeds its size bound.");
    const record = manifest.files[relative];
    if (!record || !isDeepStrictEqual(Object.keys(record).sort(), ["bytes", "sha256"]) ||
        record.bytes !== bytes.length || record.sha256 !== sha256(bytes)) throw new Error("Artifact checksum mismatch.");
    files.set(relative, bytes);
  }
  let bundledEngine = null;
  if (engine) {
    const engineDirectory = path.join(root, ENGINE_ROOT);
    const rootStat = await fs.lstat(engineDirectory);
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error("Bundled engine root is invalid.");
    const engineEntries = (await fs.readdir(engineDirectory)).sort();
    if (!isDeepStrictEqual(engineEntries, ["payload", "payload-manifest.json"])) throw new Error("Bundled engine contains an unapproved top-level entry.");
    const manifestBytes = await readConfinedFile(root, engine.manifest, { maxBytes: 8_000_000 });
    if (sha256(manifestBytes) !== engine.manifest_file_sha256) throw new Error("Bundled engine manifest file checksum mismatch.");
    const payloadManifest = validatePayloadManifest(JSON.parse(manifestBytes.toString("utf8")));
    if (payloadManifest.manifest_sha256 !== engine.payload_manifest_sha256) throw new Error("Bundled engine payload manifest checksum mismatch.");
    const payloadRoot = path.join(root, engine.root);
    await verifyPayloadManifest({ root: payloadRoot, manifest: payloadManifest });
    bundledEngine = { ...engine, manifest: payloadManifest, root: payloadRoot };
  }
  const plugin = JSON.parse(files.get(".cursor-plugin/plugin.json"));
  if (plugin.name !== manifest.name || plugin.version !== manifest.version || plugin.skills !== "./skills/" ||
      plugin.rules !== "./rules/" || plugin.hooks !== (legacy ? "./hooks/" : "./hooks/hooks.json") ||
      (!legacy && plugin.commands !== "./commands/")) throw new Error("Plugin manifest identity or component mismatch.");
  if (!isDeepStrictEqual(JSON.parse(files.get("mcp.json")), MCP_CONFIG)) throw new Error("Unapproved MCP launch configuration.");
  const hooks = JSON.parse(files.get("hooks/hooks.json"));
  if (!isDeepStrictEqual(hooks, { version: 1, hooks: { sessionStart: [{ command: 'node "${CURSOR_PLUGIN_ROOT}/hooks/session-hint.mjs"' }] } })) throw new Error("Unapproved hook launch configuration.");
  files.set("artifact.json", manifestBytes);
  return { root, manifest, files, digest: sha256(manifestBytes), engine: bundledEngine };
}
