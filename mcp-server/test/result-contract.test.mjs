import test from "node:test";
import assert from "node:assert/strict";
import { v2ToolResponse } from "../lib/result-contract.mjs";
import { createResult, RESULT_STATES } from "../../packages/core/src/results.mjs";

const FAILING = ["failed", "partial", "blocked", "cancelled"];
const EXTRAS = ["dependency_audit", "malicious_packages", "agent_security"];
const fixedTimes = { startedAt: "2026-01-01T00:00:00.000Z", completedAt: "2026-01-01T00:00:01.000Z" };
const complete = { requested: 1, scanned: 1, skipped: 0, errors: 0 };
const base = (state = "completed") => createResult({ runId: "run-1", state, coverage: state === "completed" ? complete : {}, ...fixedTimes });
const extra = (state, verdict = state === "completed" ? "pass" : "unknown") => ({ run_id: "extra-1", state, verdict });

test("v2 tool responses mirror the result as JSON text and flag every failing top-level state", () => {
  for (const state of RESULT_STATES) {
    const result = base(state); const response = v2ToolResponse(result);
    assert.equal(response.structuredContent, result);
    assert.deepEqual(JSON.parse(response.content[0].text), result);
    assert.equal(response.content[0].type, "text");
    assert.equal(response.isError, FAILING.includes(state), state);
  }
});

test("a failing companion result flags an otherwise passing response, and a passing one does not", () => {
  for (const key of EXTRAS) {
    for (const state of RESULT_STATES) {
      const response = v2ToolResponse({ ...base(), [key]: extra(state) });
      assert.equal(response.isError, FAILING.includes(state), `${key}:${state}`);
    }
    // A companion never clears a failing main result.
    assert.equal(v2ToolResponse({ ...base("failed"), [key]: extra("completed") }).isError, true);
  }
  const allPassing = Object.fromEntries(EXTRAS.map((key) => [key, extra("completed")]));
  assert.equal(v2ToolResponse({ ...base(), ...allPassing }).isError, false);
  assert.equal(v2ToolResponse({ ...base(), ...allPassing, agent_security: extra("blocked") }).isError, true);
});

test("v2 tool responses reject results that break the core contract or the output schema", () => {
  assert.throws(() => v2ToolResponse(undefined), /schema version 2/);
  assert.throws(() => v2ToolResponse({ ...base(), schema_version: "1" }), /schema version 2/);
  assert.throws(() => v2ToolResponse({ ...base(), verdict: "findings" }), /conflicts/);
  for (const mutate of [
    (r) => { r.started_at = 1; }, (r) => { r.scope = null; }, (r) => { r.limitations = [1]; }, (r) => { r.recheck_of = 5; },
    (r) => { r.coverage.not_applicable = 0.5; r.coverage.requested = 1.5; },
    ...EXTRAS.flatMap((key) => [(r) => { r[key] = extra("invented"); }, (r) => { r[key] = { ...extra("completed"), verdict: "safe" }; },
      (r) => { r[key] = { state: "completed", verdict: "pass" }; }, (r) => { r[key] = "completed"; }])
  ]) { const result = structuredClone(base()); mutate(result); assert.throws(() => v2ToolResponse(result)); }
});
