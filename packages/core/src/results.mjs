const STATES = new Set(["completed", "partial", "failed", "blocked", "cancelled", "not_run"]);
const VERDICTS = new Set(["pass", "findings", "unknown"]);

/**
 * `not_applicable` counts selected files that no bundled rule can apply to (for example documentation).
 * They are disclosed, never counted as scanned, and never hide a file the engine failed to scan.
 * @typedef {{ requested?: number, scanned?: number, skipped?: number, not_applicable?: number, errors?: number }} PartialCoverage
 */

export class ResultContractError extends Error {
  constructor(message) {
    super(message);
    this.name = "ResultContractError";
  }
}

/** @param {{ state: string, findings?: unknown[], coverage?: PartialCoverage }} input */
export function resultVerdict({ state, findings = [], coverage = {} }) {
  if (!STATES.has(state)) throw new ResultContractError(`Unknown result state: ${state}`);
  if (!Array.isArray(findings)) throw new ResultContractError("Findings must be an array.");
  if (state !== "completed") return "unknown";
  if ((coverage.errors ?? 0) > 0 || (coverage.requested ?? 0) <= 0 || (coverage.skipped ?? 0) !== 0 || (coverage.scanned ?? 0) <= 0 ||
    coverage.requested !== coverage.scanned + (coverage.not_applicable ?? 0)) {
    throw new ResultContractError("A completed result requires complete, internally consistent coverage.");
  }
  return findings.length ? "findings" : "pass";
}

/**
 * @param {{ runId: string, state: string, findings?: unknown[], coverage?: PartialCoverage, scope?: object,
 *   provenance?: object, startedAt?: string, completedAt?: string, limitations?: unknown[], errors?: unknown[] }} input
 */
export function createResult({
  runId,
  state,
  findings = [],
  coverage = {},
  scope = {},
  provenance = {},
  startedAt = new Date().toISOString(),
  completedAt = new Date().toISOString(),
  limitations = [],
  errors = []
}) {
  const normalizedCoverage = {
    requested: coverage.requested ?? 0,
    scanned: coverage.scanned ?? 0,
    skipped: coverage.skipped ?? 0,
    ...(coverage.not_applicable === undefined ? {} : { not_applicable: coverage.not_applicable }),
    errors: coverage.errors ?? errors.length
  };
  const result = {
    schema_version: "2",
    run_id: runId,
    state,
    verdict: resultVerdict({ state, findings, coverage: normalizedCoverage }),
    started_at: startedAt,
    completed_at: completedAt,
    scope,
    coverage: normalizedCoverage,
    findings,
    provenance,
    limitations,
    errors
  };
  assertResult(result);
  return result;
}

/** @param {any} result */
export function assertResult(result) {
  if (!result || result.schema_version !== "2") throw new ResultContractError("Expected result schema version 2.");
  if (!STATES.has(result.state) || !VERDICTS.has(result.verdict)) throw new ResultContractError("Result has an invalid state or verdict.");
  if (!result.run_id || typeof result.run_id !== "string") throw new ResultContractError("Result requires a run id.");
  if (!Array.isArray(result.findings) || !Array.isArray(result.errors) || !Array.isArray(result.limitations)) throw new ResultContractError("Result evidence collections must be arrays.");
  if (result.errors.length && result.coverage?.errors === 0) throw new ResultContractError("Result errors must be disclosed in coverage.");
  for (const field of ["requested", "scanned", "skipped", "errors"]) {
    if (!Number.isInteger(result.coverage?.[field]) || result.coverage[field] < 0) {
      throw new ResultContractError(`Coverage.${field} must be a non-negative integer.`);
    }
  }
  const notApplicable = result.coverage.not_applicable ?? 0;
  if (!Number.isInteger(notApplicable) || notApplicable < 0) throw new ResultContractError("Coverage.not_applicable must be a non-negative integer.");
  if (result.coverage.requested !== result.coverage.scanned + result.coverage.skipped + notApplicable) {
    throw new ResultContractError("Coverage requested must equal scanned plus skipped plus not applicable.");
  }
  const expected = resultVerdict(result);
  if (result.verdict !== expected) throw new ResultContractError(`Result verdict ${result.verdict} conflicts with its evidence (${expected}).`);
  return result;
}

export const RESULT_STATES = Object.freeze([...STATES]);
export const RESULT_VERDICTS = Object.freeze([...VERDICTS]);
