/**
 * Safety-critical regression policy for Node's textual test coverage report.
 * It protects a small implementation set rather than one overall percentage.
 */
export const SAFETY_COVERAGE_POLICY = Object.freeze({
  "authorization.mjs": { line: 95, branch: 80, functions: 85 },
  "execution.mjs": { line: 95, branch: 75, functions: 90 },
  "intel-cache.mjs": { line: 95, branch: 75, functions: 95 },
  "intelligence.mjs": { line: 95, branch: 85, functions: 90 },
  "jobs.mjs": { line: 95, branch: 85, functions: 80 },
  "paths.mjs": { line: 80, branch: 60, functions: 80 },
  "results.mjs": { line: 90, branch: 80, functions: 90 },
  "runs.mjs": { line: 95, branch: 95, functions: 95 },
  "scope.mjs": { line: 95, branch: 75, functions: 95 },
  "semgrep.mjs": { line: 90, branch: 80, functions: 85 },
  "storage.mjs": { line: 95, branch: 80, functions: 80 },
  "workflow.mjs": { line: 95, branch: 75, functions: 95 },
  "artifact.mjs": { line: 95, branch: 75, functions: 95 },
  "doctor.mjs": { line: 95, branch: 75, functions: 70 },
  "lifecycle-operations.mjs": { line: 95, branch: 80, functions: 90 },
  "lifecycle.mjs": { line: 95, branch: 95, functions: 95 },
  "executor-transport.mjs": { line: 95, branch: 80, functions: 85 },
  "handbrake.mjs": { line: 90, branch: 75, functions: 95 },
  "intelligence-tools.mjs": { line: 95, branch: 80, functions: 95 },
  "legacy-contract.mjs": { line: 95, branch: 85, functions: 95 },
  "managed-jobs.mjs": { line: 95, branch: 70, functions: 95 },
  "result-contract.mjs": { line: 95, branch: 95, functions: 95 },
  "workspace-authority.mjs": { line: 90, branch: 90, functions: 95 }
});

function parseCoverage(output, policy) {
  if (typeof output !== "string" || !output.includes("# start of coverage report") || !output.includes("# end of coverage report")) {
    throw new Error("Coverage report is missing or incomplete.");
  }
  const rows = new Map();
  for (const line of output.split(/\r?\n/)) {
    const match = /^#\s+(.+?)\s+\|\s+(\d+(?:\.\d+)?)\s+\|\s+(\d+(?:\.\d+)?)\s+\|\s+(\d+(?:\.\d+)?)\s+\|/.exec(line);
    if (!match) continue;
    const file = match[1].trim();
    if (!Object.hasOwn(policy, file)) continue;
    if (rows.has(file)) throw new Error(`Coverage report has duplicate protected entry: ${file}.`);
    rows.set(file, { line: Number(match[2]), branch: Number(match[3]), functions: Number(match[4]) });
  }
  return rows;
}

export function assertSafetyCoverage(output, policy = SAFETY_COVERAGE_POLICY) {
  const rows = parseCoverage(output, policy);
  const failures = [];
  for (const [file, minimum] of Object.entries(policy)) {
    const actual = rows.get(file);
    if (!actual) { failures.push(`${file}: missing coverage entry`); continue; }
    for (const metric of ["line", "branch", "functions"]) {
      if (!Number.isFinite(actual[metric]) || actual[metric] < minimum[metric]) {
        failures.push(`${file}: ${metric} ${actual[metric] ?? "unknown"}% is below ${minimum[metric]}%`);
      }
    }
  }
  if (failures.length) throw new Error(`Safety coverage policy failed:\n- ${failures.join("\n- ")}`);
  return rows;
}
