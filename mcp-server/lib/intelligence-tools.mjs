import * as z from "zod";
import { createResult } from "../../packages/core/src/results.mjs";
import { newRunId } from "../../packages/core/src/runs.mjs";
import { refreshDependencyIntelligence, readIntelligenceSnapshot, validateIntelligenceSnapshot } from "../../packages/core/src/intel-cache.mjs";
import { sanitizeReportEvidence } from "../../packages/core/src/reports.mjs";
import { v2ResultOutput, v2ToolResponse } from "./result-contract.mjs";

const vulnerability = z.object({ id: z.string().min(1), modified: z.string(), aliases: z.array(z.string()).optional(), related: z.array(z.string()).optional(), identity_incomplete: z.boolean().optional() }).passthrough();
export const intelligenceResultOutput = {
  ...v2ResultOutput,
  cache_age_ms: z.number().nonnegative().optional(),
  intelligence: z.object({
    reachability: z.literal("not_assessed"),
    rows: z.array(z.object({ name: z.string(), version: z.string(), vulns: z.array(vulnerability), errors: z.array(z.string()),
      direct: z.boolean().optional(), path: z.string().optional(), dev: z.boolean().optional(), optional: z.boolean().optional(),
      reachability: z.literal("not_assessed").optional(), queried_at: z.string().optional(), error: z.string().optional()
    }).strict()),
    kev: z.object({ catalogVersion: z.string(), dateReleased: z.string(), count: z.number().int().nonnegative(),
      vulnerabilities: z.array(z.object({ cveID: z.string() }).passthrough()) }).passthrough().nullable(),
    omitted: z.number().int().nonnegative().optional(), unsupported: z.number().int().nonnegative().optional()
  }).strict().optional()
};
const briefOutput = { ...intelligenceResultOutput, brief: z.string() };
const escape = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c])
  .replace(/[\\`*_\[\]{}()#+!|~-]/g, "\\$&").replace(/\r?\n/g, " ");

function briefMarkdown(result, featureSummary) {
  const lines = ["## Dependency intelligence", "", "State: " + result.state, "Verdict: " + result.verdict, ""];
  if (featureSummary) lines.push("Feature focus (user-provided context, not evidence): " + escape(featureSummary), "");
  lines.push(`Packages requested: ${result.coverage.requested}; fully queried: ${result.coverage.scanned}; skipped/incomplete: ${result.coverage.skipped}`, "Reachability: not assessed.");
  if (result.cache_age_ms !== undefined) lines.push("Updated: " + escape(result.completed_at), "Cache age (ms): " + result.cache_age_ms);
  const kev = result.intelligence?.kev;
  lines.push(kev ? `CISA catalog: ${escape(kev.catalogVersion)} (${kev.count} entries).` : "CISA KEV evidence unavailable.", "");
  for (const finding of result.findings.slice(0, 50)) lines.push(`- ${escape(finding.package)} @ ${escape(finding.version)}: ${escape(finding.rule_id)}${finding.kev_match === true ? " (CVE identity matches KEV)" : ""}`);
  if (result.findings.length > 50) lines.push("Showing the first 50 findings; structured output retains the complete sanitized evidence.");
  if (!result.findings.length) lines.push(result.state === "completed" ? "No advisories returned for the queried lockfile scope; this is not a security guarantee." : "No complete conclusion is available.");
  for (const error of result.errors) lines.push("- Incomplete: " + escape(error.message));
  for (const limitation of result.limitations) lines.push("- Limitation: " + escape(limitation));
  lines.push("", "This is cached evidence, not a new scan. Refresh only with explicit network consent and a supported package-lock.json.");
  return lines.join("\n");
}

function unavailable(code, destinations = []) {
  return createResult({ runId: newRunId(), state: "failed", scope: { kind: "dependencies", content_source: "package-lock.json" },
    provenance: { source: code === "refresh_failed" ? "refresh" : "cache_read", network_destinations: destinations },
    errors: [{ code, message: "Dependency evidence could not be safely accessed, validated or finalized. No complete conclusion is available." }] });
}

export function registerIntelligenceTools(server, { resolveWorkspaceRoot }) {
  server.registerTool("intel_refresh", {
    description: "Refresh exact npm lockfile intelligence with explicit network consent. Returns validated v2 evidence; blocked, partial and failed operations cannot pass.",
    inputSchema: { workspaceRoot: z.string().max(4096).optional(), networkAllowed: z.literal(true).optional(), maxPackages: z.number().int().positive().max(500).optional() },
    outputSchema: intelligenceResultOutput
  }, async (args) => {
    const destinations = new Set();
    let result;
    try {
      result = await refreshDependencyIntelligence(await resolveWorkspaceRoot(args), { maxPackages: args.maxPackages, networkAllowed: args.networkAllowed === true,
        fetchImpl: (url, options) => { destinations.add(new URL(url).hostname); return globalThis.fetch(url, options); } });
      if (result.intelligence) validateIntelligenceSnapshot(result);
      result = sanitizeReportEvidence(result);
      z.object(intelligenceResultOutput).passthrough().parse(result);
      return v2ToolResponse(result);
    } catch { return v2ToolResponse(unavailable("refresh_failed", [...destinations])); }
  });
  server.registerTool("layer2_brief", {
    description: "Read validated cached dependency evidence without a new scan or network call. Markdown comes first for compatibility; matching structured evidence and serialized JSON follow. Missing or stale evidence is not a pass.",
    inputSchema: { workspaceRoot: z.string().max(4096).optional(), featureSummary: z.string().max(2000).optional() },
    outputSchema: briefOutput
  }, async (args) => {
    let result;
    try {
      result = await readIntelligenceSnapshot(await resolveWorkspaceRoot(args));
      if (!result) result = createResult({ runId: newRunId(), state: "not_run", scope: { kind: "dependencies" },
        provenance: { source: "cache_read", network_destinations: [] }, limitations: ["No validated v2 snapshot is available. Legacy caches have unverified coverage and are preserved."] });
      result = sanitizeReportEvidence(result);
      result.brief = briefMarkdown(result, sanitizeReportEvidence(args.featureSummary ?? ""));
      z.object(briefOutput).passthrough().parse(result);
    } catch { result = unavailable("cache_unavailable"); result.brief = briefMarkdown(result, ""); }
    const response = v2ToolResponse(result);
    response.content.unshift({ type: "text", text: result.brief });
    return response;
  });
}
