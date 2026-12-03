import crypto from "node:crypto";
import { materializeChangesScope, materializeStagedScope, materializeWorkspaceScope, validateScopePaths, SCOPE_LIMITS } from "./scope.mjs";
import { newRunId, readRun, storeRun } from "./runs.mjs";
import { scanWithSemgrep, rulesetProvenance } from "./semgrep.mjs";
import { assertResult, createResult } from "./results.mjs";
import { readConfinedFile } from "./storage.mjs";
import { validateProjectPolicy } from "./authorization.mjs";

const MATERIALIZERS = { changes: materializeChangesScope, staged: materializeStagedScope, workspace: materializeWorkspaceScope };
async function configuration(root, networkAllowed) {
  if (typeof networkAllowed !== "boolean") throw new Error("Network consent must be a boolean.");
  const policy = await readConfinedFile(root, ".security-gate.json", { maxBytes: 100_000, optional: true });
  if (policy) validateProjectPolicy(JSON.parse(policy.toString("utf8")));
  return { schema_version: 1, checks: ["semgrep"], ruleset_sha256: (await rulesetProvenance()).sha256,
    policy_sha256: policy ? crypto.createHash("sha256").update(policy).digest("hex") : null,
    network_allowed: networkAllowed, limits: SCOPE_LIMITS };
}
function addIncomplete(result, code, message) {
  result.coverage.errors++;
  result.errors.push({ code, message });
  if (result.state === "completed" || result.state === "not_run") result.state = "partial";
  result.verdict = "unknown";
}

/** @param {any} options */
export async function checkWorkspace({ workspaceRoot, scope = "changes", scanner = scanWithSemgrep, executable, networkAllowed = false, recheckOf, requestedPaths, expectedConfiguration } = {}) {
  if (!MATERIALIZERS[scope]) throw new Error("Unsupported scope.");
  const runId = newRunId();
  let materialized, result, settings;
  try {
    settings = await configuration(workspaceRoot, networkAllowed);
    if (expectedConfiguration && JSON.stringify(settings) !== JSON.stringify(expectedConfiguration)) throw new Error("Recheck configuration changed.");
    if (requestedPaths !== undefined) validateScopePaths(requestedPaths);
    materialized = await MATERIALIZERS[scope](workspaceRoot, { paths: requestedPaths, ...settings.limits });
    const skippedCount = materialized.skipped.length;
    const evidence = { kind: scope, content_source: scope === "staged" ? "git_index" : "working_tree",
      requested_paths: materialized.requested_paths, selected_paths: materialized.selected.map((file) => file.path),
      selected_hashes: materialized.selected.map(({ path, hash }) => ({ path, hash })), files: materialized.selected,
      skipped: materialized.skipped, exclusions: materialized.exclusions, limits: materialized.limits };
    if (materialized.state === "not_run") {
      result = createResult({ runId, state: skippedCount ? "partial" : "not_run", scope: evidence,
        coverage: { requested: skippedCount, scanned: 0, skipped: skippedCount }, provenance: { engine: "semgrep" },
        errors: skippedCount ? [{ code: "scope_skipped", message: "Selected content could not be prepared for scanning." }] : [],
        limitations: [skippedCount ? "No selected content could be scanned; inspect skipped paths." : "The requested scope was empty; it was not broadened."] });
    } else {
      result = await scanner({ runId, root: materialized.root, requestedPaths: evidence.selected_paths, executable, networkAllowed });
      assertResult(result);
      if (result.run_id !== runId || result.coverage.requested !== materialized.selected.length) throw new Error("Scanner scope evidence mismatch.");
      result.scope = { ...evidence, not_applicable_paths: Array.isArray(result.scope?.not_applicable_paths) ? result.scope.not_applicable_paths : [] };
      if (skippedCount) {
        result.coverage.requested += skippedCount;
        result.coverage.skipped += skippedCount;
        addIncomplete(result, "scope_skipped", "Some selected content could not be prepared for scanning.");
        result.limitations.push("Scope preparation was incomplete; inspect skipped paths.");
      }
    }
    result.provenance.configuration = settings;
    try {
      if (JSON.stringify(await configuration(workspaceRoot, networkAllowed)) !== JSON.stringify(settings)) {
        addIncomplete(result, "configuration_changed", "Rules or project policy changed during the check.");
      }
    } catch { addIncomplete(result, "configuration_unavailable", "Rules or project policy could not be revalidated."); }
    assertResult(result);
  } catch {
    const paths = materialized?.requested_paths ?? requestedPaths ?? [];
    result = createResult({ runId, state: recheckOf && !materialized ? "blocked" : "failed",
      scope: { kind: scope, requested_paths: paths, selected_paths: [] },
      coverage: { requested: paths.length, skipped: paths.length }, provenance: { engine: "semgrep" },
      errors: [{ code: recheckOf ? "recheck_unavailable" : "workflow_failure", message: recheckOf ? "Cannot reproduce the prior scope and configuration. Review policy/rules and start a new check explicitly." : "Cannot prepare the requested scope or validate its configuration." }],
      limitations: ["No fallback scope or configuration was used."] });
  } finally { await materialized?.cleanup?.(); }
  if (recheckOf) result.recheck_of = recheckOf;
  // Storage failures are not caught and rewritten over the same immutable run.
  await storeRun(workspaceRoot, result);
  return result;
}

/** @param {any} options */
export async function recheckWorkspace({ workspaceRoot, runId, scanner, executable, networkAllowed = false }) {
  const previous = await readRun(workspaceRoot, runId);
  const paths = previous.scope.requested_paths;
  let valid = false;
  try {
    validateScopePaths(paths);
    valid = !!MATERIALIZERS[previous.scope.kind] && paths.length === previous.coverage.requested &&
      previous.provenance.configuration?.schema_version === 1;
  } catch { /* A legacy or malformed record cannot authorize scope expansion. */ }
  if (!valid) {
    const result = createResult({ runId: newRunId(), state: "blocked", scope: { kind: previous.scope.kind },
      errors: [{ code: "recheck_contract_missing", message: "This run lacks a reproducible path/configuration contract. Start a new check explicitly." }] });
    result.recheck_of = previous.run_id;
    await storeRun(workspaceRoot, result);
    return result;
  }
  return checkWorkspace({ workspaceRoot, scope: previous.scope.kind, scanner, executable, networkAllowed,
    recheckOf: previous.run_id, requestedPaths: paths, expectedConfiguration: previous.provenance.configuration });
}

export { readRun } from "./runs.mjs";
