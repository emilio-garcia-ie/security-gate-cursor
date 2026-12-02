import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {
  DEFAULT_RULESET,
  checkWorkspace,
  createPrivateTempDir,
  removePrivateTempDir,
  runSemgrepCommand,
  scanWithSemgrep
} from "@security-gate/core";

const LANGUAGE_EXTENSIONS = {
  javascript: "js", typescript: "ts", python: "py", go: "go", java: "java", ruby: "rb",
  php: "php", c: "c", cpp: "cpp", csharp: "cs", kotlin: "kt", rust: "rs"
};

function legacyPayload(result) {
  const findings = result.findings ?? [];
  return {
    ...result,
    ok: result.state === "completed",
    state: result.state,
    verdict: result.verdict,
    run_id: result.run_id,
    findings_present: findings.length > 0,
    summary: {
      total_findings: findings.length,
      engine_errors: result.coverage?.errors ?? 0,
      sample_findings: findings.slice(0, 10)
    },
    coverage: result.coverage,
    limitations: result.limitations,
    errors: result.errors
  };
}

export async function semgrepStatus({ workspaceRoot = process.cwd(), executable = "semgrep" } = {}) {
  let version = null;
  try {
    const result = await runSemgrepCommand({ command: executable, args: ["scan", "--version", "--disable-version-check"], cwd: workspaceRoot, timeoutMs: 5000, maxOutputBytes: 4096 });
    version = result.ok ? result.stdout.trim() || null : null;
  } catch { version = null; }
  return {
    ok: true,
    engine: version ? "host" : "none",
    host_semgrep: { available: Boolean(version), version },
    docker: { available: false, version: null },
    next_action_hint: version ? "Executable discovered, not engine-verified. Use security_gate_status with probe=true for offline fixture verification." : "Install Semgrep, then rerun security_gate_status with probe=true."
  };
}

async function scanMaterialized({ workspaceRoot, relativePath, config, executable }) {
  if (config !== undefined && config !== DEFAULT_RULESET) throw new Error("Only the bundled ruleset is supported by this compatibility adapter.");
  return checkWorkspace({ workspaceRoot, scope: "workspace", requestedPaths: relativePath === undefined || relativePath === "." ? undefined : [relativePath], executable });
}

export async function semgrepScanPath({ workspaceRoot, targetPath, config, extraArgs = [], executable = "semgrep" }) {
  if (extraArgs.length) return { ok: false, state: "blocked", blocked_reason: "extra_args is deprecated and rejected by the safe Semgrep adapter." };
  try {
    return legacyPayload(await scanMaterialized({ workspaceRoot, relativePath: targetPath, config, executable }));
  } catch {
    return { ok: false, state: "failed", verdict: "unknown", blocked_reason: "The selected scope, ruleset or run storage could not be safely accessed." };
  }
}

export async function semgrepScanText({ workspaceRoot, snippet, language, config, extraArgs = [], executable = "semgrep" }) {
  if (config !== undefined && config !== DEFAULT_RULESET) return { ok: false, state: "blocked", verdict: "unknown", blocked_reason: "Only the bundled ruleset is supported by this compatibility adapter." };
  if (extraArgs.length) return { ok: false, state: "blocked", blocked_reason: "extra_args is deprecated and rejected by the safe Semgrep adapter." };
  const extension = LANGUAGE_EXTENSIONS[String(language ?? "").toLowerCase()];
  if (!extension) return { ok: false, state: "blocked", blocked_reason: "A supported language is required for scan_text." };
  if (typeof snippet !== "string" || !snippet.length || Buffer.byteLength(snippet) > 200_000) return { ok: false, state: "blocked", blocked_reason: "snippet must be non-empty and at most 200 KB." };
  const temp = await createPrivateTempDir();
  const relativePath = `snippet.${extension}`;
  try {
    await fs.writeFile(path.join(temp, relativePath), snippet, { mode: 0o600 });
    return legacyPayload(await scanWithSemgrep({ runId: `legacy-${crypto.randomUUID()}`, root: temp, requestedPaths: [relativePath], config: config ?? DEFAULT_RULESET, executable, signal: undefined }));
  } finally {
    await removePrivateTempDir(temp);
  }
}

/** @param {any} options */
export async function runSemgrepAction({ action, workspaceRoot, target_path, config, extra_args, snippet, language, executable = "semgrep" }) {
  if (action === "status") return semgrepStatus({ workspaceRoot, executable });
  if (action === "scan_path") return semgrepScanPath({ workspaceRoot, targetPath: target_path, config, extraArgs: extra_args, executable });
  if (action === "scan_text") return semgrepScanText({ workspaceRoot, snippet, language, config, extraArgs: extra_args, executable });
  return { ok: false, state: "blocked", blocked_reason: `Unknown action: ${action}` };
}
