import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { createPrivateTempDir, removePrivateTempDir } from "../../../core/src/paths.mjs";
import { createPayloadManifest } from "../../../core/src/payload-manifest.mjs";

export async function fixture(t, version = "0.4.0", { legacy = false, engine = false } = {}) {
  const artifact = await import("../../src/artifact.mjs");
  const root = await createPrivateTempDir("security-gate-install-test-");
  t.after(() => removePrivateTempDir(root));
  const artifactRoot = path.join(root, "artifact ü with spaces");
  const installRoot = path.join(root, "host plugins");
  await fs.mkdir(artifactRoot); await fs.mkdir(installRoot);
  const files = {};
  for (const relative of legacy ? artifact.LEGACY_ARTIFACT_FILES : artifact.ARTIFACT_FILES) {
    let text = "fixture\n";
    if (relative === ".cursor-plugin/plugin.json") text = JSON.stringify({ name: "security-gate", version, skills: "./skills/", rules: "./rules/", hooks: legacy ? "./hooks/" : "./hooks/hooks.json", ...(legacy ? {} : { commands: "./commands/" }) });
    if (relative === "mcp.json") text = JSON.stringify({ mcpServers: { "security-gate": { command: "node", args: ["${CURSOR_PLUGIN_ROOT}/dist/mcp/index.mjs"], cwd: "${CURSOR_PLUGIN_ROOT}", env: { SECURITY_GATE_WORKSPACE: "${workspaceFolder}" } } } });
    if (relative === "hooks/hooks.json") text = JSON.stringify({ version: 1, hooks: { sessionStart: [{ command: 'node "${CURSOR_PLUGIN_ROOT}/hooks/session-hint.mjs"' }] } });
    const output = path.join(artifactRoot, relative);
    await fs.mkdir(path.dirname(output), { recursive: true });
    await fs.writeFile(output, text);
    files[relative] = { sha256: crypto.createHash("sha256").update(text).digest("hex"), bytes: Buffer.byteLength(text) };
  }
  let bundled = null;
  if (engine) {
    const payload = path.join(artifactRoot, "engines/semgrep-macos-arm64/payload");
    await fs.mkdir(path.join(payload, "bin"), { recursive: true });
    await fs.writeFile(path.join(payload, "bin/security-gate-semgrep"), "#!/bin/sh\nexit 0\n", { mode: 0o700 });
    await fs.writeFile(path.join(payload, "fixture.dat"), "engine fixture");
    const payloadManifest = await createPayloadManifest({ root: payload });
    const bytes = Buffer.from(JSON.stringify(payloadManifest, null, 2) + "\n");
    await fs.writeFile(path.join(artifactRoot, "engines/semgrep-macos-arm64/payload-manifest.json"), bytes);
    bundled = { platform: "darwin-arm64", root: "engines/semgrep-macos-arm64/payload", manifest: "engines/semgrep-macos-arm64/payload-manifest.json",
      manifest_file_sha256: crypto.createHash("sha256").update(bytes).digest("hex"), payload_manifest_sha256: payloadManifest.manifest_sha256 };
  }
  await fs.writeFile(path.join(artifactRoot, "artifact.json"), JSON.stringify(engine ? { schema_version: 2, name: "security-gate", version, files, engine: bundled } : { schema_version: 1, name: "security-gate", version, files }));
  return { root, artifactRoot, installRoot, target: path.join(installRoot, "security-gate"), ...artifact };
}
export const ready = { state: "ready", engine_ready: true, mcp_verified: true, host_verified: false,
  probe_used: true, semgrep: "1.100.0", self_check: { safe: "pass", vulnerable: "findings", ruleset_sha256: "a".repeat(64) } };
