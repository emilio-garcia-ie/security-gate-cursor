import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "./paths.mjs";
import { scanWithSemgrep, rulesetProvenance, runSemgrepCommand } from "./semgrep.mjs";
import { runCommand } from "./execution.mjs";

/**
 * Engine readiness is necessary but not sufficient for an installed MCP workflow.
 * @param {{ probe?: boolean, mcpVerified?: boolean, executable?: string, runner?: typeof runCommand, signal?: AbortSignal }} options
 */
export async function getReadiness({ probe = false, mcpVerified = false, executable = "semgrep", runner = runCommand, signal } = {}) {
  const result = { state: "installed_not_ready", semgrep: null, engine_ready: false, mcp_verified: mcpVerified === true,
    probe_used: probe === true, self_check: { safe: "not_run", vulnerable: "not_run", ruleset_sha256: null },
    next_action: "Request security_gate_status with probe=true to run two local engine fixtures; no project files are scanned." };
  if (probe !== true) return result;
  let root;
  try {
    root = await createPrivateTempDir("security-gate-readiness-");
    const version = await runSemgrepCommand({ command: executable, args: ["scan", "--version", "--disable-version-check"], cwd: root, timeoutMs: 5000, maxOutputBytes: 4096, signal }, { runner });
    if (!version.ok || !/^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(version.stdout.trim())) throw new Error("Unverified engine version.");
    result.semgrep = version.stdout.trim();
    const ruleset = await rulesetProvenance();
    result.self_check.ruleset_sha256 = ruleset.sha256;
    await fs.writeFile(path.join(root, "safe.py"), "fixture_value = 42\n", { mode: 0o600 });
    await fs.writeFile(path.join(root, "vulnerable.py"), 'password = "security-gate-fixture-not-a-secret"\n', { mode: 0o600 });
    const bounded = (request) => runner({ ...request, timeoutMs: 15000, maxOutputBytes: 1_000_000 });
    const safe = await scanWithSemgrep({ runId: "readiness-safe", root, requestedPaths: ["safe.py"], executable, runner: bounded, signal });
    const vulnerable = await scanWithSemgrep({ runId: "readiness-vulnerable", root, requestedPaths: ["vulnerable.py"], executable, runner: bounded, signal });
    result.self_check.safe = safe.verdict;
    result.self_check.vulnerable = vulnerable.verdict;
    const expectedFinding = /** @type {any[]} */ (vulnerable.findings).some((finding) => /(?:^|\.)security-gate-hardcoded-password$/.test(finding.rule_id) && finding.path === "vulnerable.py");
    result.engine_ready = safe.state === "completed" && safe.verdict === "pass" && vulnerable.state === "completed" &&
      vulnerable.verdict === "findings" && expectedFinding && (await rulesetProvenance()).sha256 === ruleset.sha256;
    if (result.engine_ready && result.mcp_verified) {
      result.state = "ready";
      result.next_action = "Run security_gate_check with changes scope. Readiness does not mean your project has passed a scan.";
    } else if (result.engine_ready) {
      result.next_action = "The local engine passed its fixtures. Request security_gate_status with probe=true through Cursor to verify the MCP connection.";
    } else {
      result.next_action = "Semgrep did not pass both bundled fixtures. Check the engine/rules compatibility before scanning a project.";
    }
  } catch {
    result.state = "installed_not_ready";
    result.engine_ready = false;
    result.next_action = "Make a supported Semgrep engine available on PATH, then rerun doctor. No software was installed automatically.";
  } finally { if (root) await removePrivateTempDir(root); }
  return result;
}
