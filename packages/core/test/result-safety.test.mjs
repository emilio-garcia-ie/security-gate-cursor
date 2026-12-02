import assert from "node:assert/strict";
import test from "node:test";
import { createResult } from "../src/results.mjs";

test("shared completed results require positive coverage with no unassessed skips", () => {
  for (const coverage of [{ requested: 0, scanned: 0 }, { requested: 1, scanned: 0, skipped: 1 }, { requested: 2, scanned: 1, skipped: 1 }]) {
    assert.throws(() => createResult({ runId: "invalid", state: "completed", coverage }));
  }
});

test("shared results reject non-array findings and undisclosed errors", () => {
  assert.throws(() => createResult({ runId: "invalid", state: "completed", coverage: { requested: 1, scanned: 1 }, findings: {} }));
  assert.throws(() => createResult({ runId: "invalid", state: "completed", coverage: { requested: 1, scanned: 1, errors: 0 }, errors: [{ code: "hidden_failure" }] }));
});
