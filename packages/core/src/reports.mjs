import { assertResult } from "./results.mjs";
import { redact } from "./execution.mjs";

function privateText(value) {
  return redact(value)
    .replace(/https?:\/\/[^\s<>"']+/gi, (text) => {
      try {
        const url = new URL(text);
        if (url.username || url.password || /\.(internal|local|lan|corp)$/i.test(url.hostname)) return "[REDACTED_URL]";
        if (url.search) url.search = "?redacted";
        url.hash = "";
        return url.href;
      } catch { return "[REDACTED_URL]"; }
    })
    .replace(/\/(?:Users|home)\/[^\s<>"'`]+/g, "[REDACTED_PATH]")
    .replace(/[A-Za-z]:\\Users\\[^\s<>"'`]+/g, "[REDACTED_PATH]")
    .replace(/\b(?:[a-z0-9-]+\.)+(?:internal|local|lan|corp)\b/gi, "[REDACTED_HOST]")
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** Sanitize a copy, not persisted evidence. This is best-effort privacy, not a DLP guarantee. */
export function sanitizeReportEvidence(value) {
  let nodes = 0;
  function visit(item, key = "", depth = 0) {
    if (++nodes > 100000 || depth > 30) throw new Error("Report evidence exceeds rendering bounds.");
    if (/^(?:api[_-]?key|token|secret|password|authorization|credentials|env|environment|workspace_root|workspaceRoot)$/i.test(key)) return "[REDACTED]";
    if (typeof item === "string") {
      if (/^(?:path|cwd|root)$/i.test(key) && /^(?:\/|[A-Za-z]:\\)/.test(item)) return "[REDACTED_PATH]";
      return privateText(item);
    }
    if (Array.isArray(item)) return item.map((child) => visit(child, "", depth + 1));
    if (item && typeof item === "object") return Object.fromEntries(Object.entries(item).map(([name, child]) => [privateText(name), visit(child, name, depth + 1)]));
    return item;
  }
  return visit(value);
}

function escaped(value) {
  return String(value ?? "").replace(/[&<>\"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);
}

function model(result) {
  assertResult(result);
  const action = result.state === "completed" ? result.verdict === "pass" ? "No policy-relevant findings were reported for the covered files." : "Review the findings, make a deliberate fix, then run the recorded recheck command." : "Do not treat this result as clean. Resolve the stated limitation, then recheck.";
  const evidence = sanitizeReportEvidence(result);
  evidence.report = {
    schema_version: 1,
    next_action: action,
    recheck_command: /^[A-Za-z0-9][A-Za-z0-9-]{0,127}$/.test(result.run_id) ? `security-gate recheck --run ${result.run_id}` : null,
    privacy: "Recognized credentials, home paths, internal hostnames and raw environments are redacted. Review before sharing; arbitrary secrets and organization-specific hostnames may remain. Run recheck from the original application workspace."
  };
  return { ...evidence, evidence, action, scanned: `${result.coverage.scanned}/${result.coverage.requested}` };
}

const markdownText = (value) => escaped(value).replace(/[\\`*_\[\]{}()#+!|~-]/g, "\\$&").replace(/\r?\n/g, " ");
const evidenceJson = (view) => JSON.stringify(view.evidence, null, 2);

export function renderMarkdown(result) {
  const view = model(result);
  const lines = [
    "# Security Gate report",
    "",
    `- **State:** ${view.state}`,
    `- **Verdict:** ${view.verdict}`,
    `- **Run:** ${markdownText(view.run_id)}`,
    `- **Scope:** ${markdownText(view.scope.kind ?? "unknown")}`,
    `- **Coverage:** ${view.scanned} scanned; ${view.coverage.skipped} skipped; ${view.coverage.not_applicable ?? 0} not applicable; ${view.coverage.errors} errors`,
    "",
    "## Next action",
    "",
    view.action,
    "",
    view.report.recheck_command ? `Recheck from the original application workspace: \`${view.report.recheck_command}\`` : "No safe recheck command is available for this record.",
    "",
    "## Findings",
    ""
  ];
  if (!view.findings.length) lines.push("No findings are represented in this stored result.");
  for (const finding of view.findings) lines.push(`- **${markdownText(finding.severity ?? "UNKNOWN")}** ${markdownText(finding.rule_id ?? "finding")} — ${markdownText(finding.path ?? "unknown")}:${markdownText(finding.line ?? "?")}: ${markdownText(finding.message ?? "")}`);
  if (view.limitations.length || view.errors.length) {
    lines.push("", "## Limitations and errors", "");
    for (const item of [...view.limitations, ...view.errors.map((error) => error.message)]) lines.push(`- ${markdownText(item)}`);
  }
  lines.push("", "## Privacy", "", view.report.privacy, "", "## Scope and provenance evidence", "", "```json", evidenceJson(view).replace(/`/g, "\\u0060").replace(/</g, "\\u003c").replace(/>/g, "\\u003e"), "```");
  return `${lines.join("\n")}\n`;
}

export function renderHtml(result) {
  const view = model(result);
  const findings = view.findings.length ? view.findings.map((finding) => `<li><strong>${escaped(finding.severity ?? "UNKNOWN")}</strong> ${escaped(finding.rule_id ?? "finding")} — <code>${escaped(finding.path ?? "unknown")}:${escaped(finding.line ?? "?")}</code>: ${escaped(finding.message)}</li>`).join("") : "<li>No findings are represented in this stored result.</li>";
  const limitations = [...view.limitations, ...view.errors.map((error) => error.message)].map((item) => `<li>${escaped(item)}</li>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Security Gate report</title><style>body{font:16px system-ui,sans-serif;max-width:70ch;margin:2rem auto;padding:0 1rem;color:#171717;background:#fff}code,pre{overflow-wrap:anywhere;white-space:pre-wrap}dt{font-weight:700}dd{margin:0 0 1rem}summary{cursor:pointer}summary:focus-visible{outline:3px solid #005fcc;outline-offset:3px}@media print{body{max-width:none}}</style></head><body><main aria-labelledby="report-title"><h1 id="report-title">Security Gate report</h1><dl aria-label="Run summary"><dt>Run</dt><dd>${escaped(view.run_id)}</dd><dt>State</dt><dd>${escaped(view.state)}</dd><dt>Verdict</dt><dd>${escaped(view.verdict)}</dd><dt>Scope</dt><dd>${escaped(view.scope.kind ?? "unknown")}</dd><dt>Coverage</dt><dd>${escaped(view.scanned)} scanned; ${view.coverage.skipped} skipped; ${view.coverage.not_applicable ?? 0} not applicable; ${view.coverage.errors} errors</dd></dl><h2>Next action</h2><p>${escaped(view.action)}</p><p>Recheck from the original application workspace: <code>${escaped(view.report.recheck_command ?? "No safe command available.")}</code></p><h2>Findings</h2><ul>${findings}</ul>${limitations ? `<h2>Limitations and errors</h2><ul>${limitations}</ul>` : ""}<h2>Privacy</h2><p>${escaped(view.report.privacy)}</p><details><summary>Scope and provenance evidence</summary><pre id="run-evidence">${escaped(evidenceJson(view))}</pre></details></main></body></html>`;
}

/**
 * Minimal deterministic report-accessibility contract. This complements, but
 * cannot replace, keyboard and screen-reader testing in a real browser.
 */
export function assertHtmlReportAccessibility(html) {
  if (typeof html !== "string" || !/^<!doctype html>/i.test(html)) throw new Error("Report must declare HTML5.");
  if (!/<html\s+lang=(?:"en"|'en')>/i.test(html)) throw new Error("Report must declare its language.");
  if (!/<meta\s+charset=(?:"utf-8"|'utf-8')>/i.test(html) || !/<meta\s+name=(?:"viewport"|'viewport')/i.test(html)) throw new Error("Report must declare character set and viewport.");
  if (!/<title>[^<]+<\/title>/i.test(html)) throw new Error("Report must have a title.");
  if (!/<main\s+aria-labelledby=(?:"report-title"|'report-title')>/i.test(html) || !/<h1\s+id=(?:"report-title"|'report-title')>[^<]+<\/h1>/i.test(html)) throw new Error("Report must have a named main landmark and primary heading.");
  const headings = [...html.matchAll(/<h([1-6])(?:\s[^>]*)?>/gi)].map((match) => Number(match[1]));
  if (headings[0] !== 1 || headings.some((level, index) => index > 0 && level > headings[index - 1] + 1)) throw new Error("Report headings must not skip levels.");
  if (!/<dl\s+aria-label=(?:"Run summary"|'Run summary')>/i.test(html) || (html.match(/<dt>/gi)?.length ?? 0) !== (html.match(/<dd>/gi)?.length ?? 0)) throw new Error("Report summary must be a labelled, balanced definition list.");
  if (!/<details>\s*<summary>[^<]+<\/summary>/i.test(html)) throw new Error("Report evidence must use a native disclosure control.");
  if (!/summary:focus-visible/.test(html)) throw new Error("Report disclosure must have a visible keyboard focus style.");
  if (/\btabindex\s*=\s*["']?[1-9]/i.test(html) || /\bautofocus\b/i.test(html) || /\son[a-z]+\s*=/i.test(html)) throw new Error("Report must not introduce inaccessible focus order or inline event handlers.");
  return true;
}

export function renderReport(result, format) {
  if (format === "json") return `${evidenceJson(model(result))}\n`;
  if (format === "md") return renderMarkdown(result);
  if (format === "html") return renderHtml(result);
  throw new Error(`Unsupported report format: ${format}`);
}
