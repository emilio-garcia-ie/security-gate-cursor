import * as z from "zod";
import { assertResult } from "../../packages/core/src/results.mjs";
import { sanitizeReportEvidence } from "../../packages/core/src/reports.mjs";
import { v2ResultOutput } from "./result-contract.mjs";

const capability = z.object({ available: z.boolean(), version: z.string().nullable() }).strict();
const node = z.object({ version: z.string(), satisfies22: z.boolean() }).strict();
const install = z.object({ commands: z.array(z.string()), limitation: z.string(), privacy: z.string().optional() }).strict();
const discovery = { workspaceRoot: z.string(), readiness: z.literal("unverified"), limitation: z.string() };
const job = z.object({ run_id: z.string(), state: z.enum(["running", "completed", "failed", "cancelled"]), reason: z.string().optional(),
  exit_code: z.number().int().nullable().optional(), note: z.string().optional(), stdout_tail: z.string().optional(), stderr_tail: z.string().optional() }).strict();
const run = { dry_run: z.literal(true).optional(), planned_command: z.array(z.string()).optional(), job: job.optional(), next_step: z.string().optional() };
const common = { schema_version: z.literal("legacy-1"), ok: z.boolean(), action: z.string().optional(),
  state: z.enum(["completed", "blocked", "failed"]), verdict: z.literal("unknown"), blocked_reason: z.string().optional() };
const fields = {
  deepsec_review: {
    status: z.object({ ...discovery, node, pnpm: capability,
      scaffold: z.object({ exists: z.boolean(), package_json: z.boolean(), env_file: z.boolean() }).strict(),
      credentials: z.literal("[REDACTED]") }).strict().optional(),
    install_plan: install.optional(), findings_present: z.boolean().optional(), finding_files: z.array(z.string()).optional(),
    ...run, files: z.array(z.string()).optional(), pinned: z.object({ package: z.string(), version: z.string(), integrity: z.string() }).strict().optional(),
    exported: z.literal(true).optional(), report_dir: z.string().optional(), limitation: z.string().optional()
  },
  shannon_pentest: {
    status: z.object({ ...discovery, ok: z.boolean(), docker: capability, node, npx: capability, credentials: z.literal("[REDACTED]"),
      target: z.object({ ok: z.boolean(), reason: z.string(), host: z.string().optional(), scheme: z.string().optional() }).strict() }).strict().optional(),
    install_plan: install.optional(), report_dir: z.string().optional(), files: z.array(z.string()).optional(),
    ...run, container_target: z.string().optional(),
    pinned: z.object({ package: z.string(), version: z.string(), integrity: z.string(), worker_image: z.string() }).strict().optional(),
    shannon_workspace: z.string().optional(), stopped: z.literal(true).optional(), limitation: z.string().optional()
  },
  lab_bootstrap: { ...Object.fromEntries(Object.entries(discovery).map(([key, value]) => [key, value.optional()])),
    docker: capability.optional(), python: capability.optional(), auto_start_performed: z.literal(false).optional(), install_plan: install.optional(),
    ...run, compose_binding: z.string().optional(), network_destinations: z.array(z.string()).optional(), stopped: z.literal(true).optional() },
  llamafirewall_advisor: {
    status: z.object({ ...discovery, python: capability,
      agentic_signals: z.object({ agentic: z.boolean(), evidence: z.array(z.string()) }).strict(),
      llamafirewall: z.object({ declared: z.boolean(), importable: z.null() }).strict() }).strict().optional(),
    install_plan: install.optional(), snippet: z.string().optional()
  },
  semgrep_scan: {
    ...Object.fromEntries(Object.entries(v2ResultOutput).map(([key, value]) => [key, value.optional()])),
    schema_version: z.enum(["legacy-1", "2"]), state: v2ResultOutput.state, verdict: v2ResultOutput.verdict,
    engine: z.enum(["host", "none"]).optional(), host_semgrep: capability.optional(), docker: capability.optional(), next_action_hint: z.string().optional(),
    findings_present: z.boolean().optional(), summary: z.object({ total_findings: z.number().int().nonnegative(), engine_errors: z.number().int().nonnegative(), sample_findings: z.array(z.unknown()) }).strict().optional()
  }
};

export const legacyOutputSchemas = Object.fromEntries(Object.entries(fields).map(([name, value]) => [name, { ...common, ...value }]));

export function normalizeLegacyResult(name, payload) {
  if (!payload || typeof payload.ok !== "boolean") throw new Error("Missing compatibility outcome.");
  if (payload.schema_version === "2") {
    if (name !== "semgrep_scan") throw new Error("Unexpected scan evidence.");
    assertResult(payload);
    if (payload.ok !== (payload.state === "completed")) throw new Error("Conflicting compatibility outcome.");
  } else {
    if (payload.schema_version !== undefined && payload.schema_version !== "legacy-1") throw new Error("Unknown compatibility schema.");
    if (payload.verdict !== undefined && payload.verdict !== "unknown") throw new Error("Metadata cannot claim a scan verdict.");
    const state = payload.state ?? (payload.ok ? "completed" : "failed");
    if (payload.ok !== (state === "completed")) throw new Error("Conflicting metadata state.");
    payload = { ...payload, schema_version: "legacy-1", state, verdict: "unknown" };
  }
  const value = sanitizeReportEvidence(payload);
  z.object(legacyOutputSchemas[name]).strict().parse(value);
  if (value.schema_version === "2") assertResult(value);
  return value;
}

export function registerLegacyTool(server, name, description, inputSchema, handler) {
  if (!legacyOutputSchemas[name]) throw new Error("Missing legacy contract.");
  server.registerTool(name, { description, inputSchema, outputSchema: legacyOutputSchemas[name] }, async (args) => {
    let payload;
    try { payload = normalizeLegacyResult(name, await handler(args)); }
    catch { payload = { schema_version: "legacy-1", ok: false, state: "failed", verdict: "unknown", blocked_reason: "The requested operation, workspace or returned evidence could not be safely accessed or validated." }; }
    return { structuredContent: payload, content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
      isError: !payload.ok || ["partial", "failed", "blocked", "cancelled"].includes(payload.state) };
  });
}
