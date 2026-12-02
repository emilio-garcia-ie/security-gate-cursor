import test from "node:test";
import assert from "node:assert/strict";
import { createResult } from "../src/results.mjs";
import { assertHtmlReportAccessibility, renderReport } from "../src/reports.mjs";

const decodeHtml = (text) => text.replace(/&(?:amp|lt|gt|quot|#39);/g, (entity) => ({ "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'" })[entity]);
for (const state of ["completed", "partial", "failed", "blocked", "cancelled", "not_run"]) {
  test(`stored ${state} evidence agrees in JSON, Markdown and self-contained HTML`, () => {
    const result = createResult({ runId: "report-fixture", state, scope: { kind: "changes", selected_hashes: [{ path: "app.py", hash: "a".repeat(64) }] },
      coverage: { requested: 1, scanned: 1 }, provenance: { engine: "fixture", ruleset: { sha256: "b".repeat(64) }, network: "disabled" }, limitations: ["Fixture coverage only."] });
    const original = JSON.stringify(result);
    const json = JSON.parse(renderReport(result, "json"));
    const md = renderReport(result, "md"), html = renderReport(result, "html");
    assert.deepEqual(JSON.parse(md.match(/```json\n([\s\S]*?)\n```/)[1]), json);
    assert.deepEqual(JSON.parse(decodeHtml(html.match(/<pre id="run-evidence">([\s\S]*?)<\/pre>/)[1])), json);
    assert.equal(json.state, result.state); assert.equal(json.verdict, result.verdict);
    assert.deepEqual(json.coverage, result.coverage); assert.deepEqual(json.provenance, result.provenance);
    assert.equal(json.report.recheck_command, "security-gate recheck --run report-fixture");
    assert.equal(JSON.stringify(result), original);
    assert.doesNotMatch(html, /<script|<iframe|\ssrc=|\shref=/i);
    assert.match(html, /<html lang="en">/);
    assert.match(html, /<main aria-labelledby="report-title">/);
    assert.match(html, /<h1 id="report-title">Security Gate report<\/h1>/);
    assert.match(html, /<dl aria-label="Run summary">/);
    assert.match(html, /<summary>Scope and provenance evidence<\/summary>/);
    assert.match(html, /summary:focus-visible/);
    assert.equal(assertHtmlReportAccessibility(html), true);
  });
}
test("reports redact recognized private data and escape injection without mutating stored evidence", () => {
  const result = createResult({ runId: "report-secret", state: "completed", coverage: { requested: 1, scanned: 1 },
    findings: [{ rule_id: "example", path: "/Users/private-owner/code/app.py", severity: "HIGH", line: 1,
      message: '<script>alert(1)</script> token=secret-value https://name:password@service.internal/path?q=secret-value ```\n# forged title\u001b[31m' }],
    provenance: { api_key: "raw-secret-value", environment: { PRIVATE_DATA: "raw-environment" } } });
  const original = JSON.stringify(result);
  for (const format of ["md", "json", "html"]) {
    const text = renderReport(result, format);
    assert.doesNotMatch(text, /private-owner|secret-value|raw-environment|service\.internal|name:password|\u001b/);
    assert.match(text, /REDACTED/);
  }
  for (const format of ["md", "html"]) assert.doesNotMatch(renderReport(result, format), /<script>/);
  assert.equal(JSON.stringify(result), original);
});
test("unsafe run IDs never produce an executable recheck command", () => {
  const result = createResult({ runId: "x; touch /tmp/unsafe", state: "not_run" });
  assert.equal(JSON.parse(renderReport(result, "json")).report.recheck_command, null);
});

test("HTML report accessibility contract rejects missing landmarks and unsafe focus behavior", () => {
  const result = createResult({ runId: "report-accessibility", state: "completed", coverage: { requested: 1, scanned: 1 } });
  const html = renderReport(result, "html");
  assert.throws(() => assertHtmlReportAccessibility(html.replace('aria-labelledby="report-title"', "")), /landmark/i);
  assert.throws(() => assertHtmlReportAccessibility(html.replace("summary:focus-visible", "summary:focus-hidden")), /focus/i);
  assert.throws(() => assertHtmlReportAccessibility(html.replace("<body>", '<body tabindex="1">')), /focus order/i);
});
