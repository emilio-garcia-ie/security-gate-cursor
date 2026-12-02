import test from "node:test";
import assert from "node:assert/strict";
import { assertCompleteTap } from "../../../scripts/test.mjs";
import { assertSafetyCoverage } from "../../../scripts/coverage-policy.mjs";
const complete = "# tests 2\n# pass 2\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n";
test("mandatory quality run refuses skipped, pending, failed, cancelled and incomplete TAP summaries", () => {
  assert.doesNotThrow(() => assertCompleteTap(complete));
  for (const name of ["fail", "cancelled", "skipped", "todo"]) assert.throws(() => assertCompleteTap(complete.replace(`# ${name} 0`, `# ${name} 1`)));
  assert.throws(() => assertCompleteTap(""));
  assert.throws(() => assertCompleteTap(complete.replace("# pass 2", "# pass 1")));
  assert.throws(() => assertCompleteTap(complete.replace("# tests 2", "# tests 0")));
});

const coverage = (rows) => [
  "# start of coverage report",
  "# file | line % | branch % | funcs % | uncovered lines",
  ...rows.map(([file, line, branch, funcs]) => `#  ${file} | ${line.toFixed(2)} | ${branch.toFixed(2)} | ${funcs.toFixed(2)} |`),
  "# end of coverage report"
].join("\n");

test("safety coverage gate requires every protected boundary and rejects regressions", async () => {
  const { SAFETY_COVERAGE_POLICY } = await import("../../../scripts/coverage-policy.mjs");
  const rows = Object.entries(SAFETY_COVERAGE_POLICY).map(([file, minimum]) => [file, minimum.line, minimum.branch, minimum.functions]);
  assert.doesNotThrow(() => assertSafetyCoverage(coverage(rows)));
  assert.throws(() => assertSafetyCoverage(coverage(rows.filter(([file]) => file !== "storage.mjs"))), /missing/i);
  const low = rows.map((row) => [...row]); low[0][2] -= 0.01;
  assert.throws(() => assertSafetyCoverage(coverage(low)), /coverage/i);
  assert.throws(() => assertSafetyCoverage("# start of coverage report\n# end of coverage report"), /missing/i);
});
