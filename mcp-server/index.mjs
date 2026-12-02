#!/usr/bin/env node
/**
 * Security Gate MCP server
 * Tools: handbrake_scan, project_profile, intel_refresh, layer2_brief, lab_bootstrap,
 *        deepsec_review, shannon_pentest, llamafirewall_advisor, semgrep_scan
 */
import { projectProfile } from "../packages/core/src/profile.mjs";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import * as z from "zod";
import { runLabAction } from "./lib/lab-bootstrap.mjs";
import { runDeepSecAction } from "./lib/deepsec.mjs";
import { runShannonAction } from "./lib/shannon.mjs";
import { runLlamaFirewallAction } from "./lib/llamafirewall-advisor.mjs";
import { runSemgrepAction } from "./lib/semgrep-scan.mjs";
import { runHandbrakeScan } from "./lib/handbrake.mjs";
import { checkWorkspace, recheckWorkspace, readRun, renderReport, createJobManager, getReadiness, createResult, newRunId, resolveBundledSemgrep } from "@security-gate/core";
import { registerManagedJobTools } from "./lib/managed-jobs.mjs";
import { registerIntelligenceTools } from "./lib/intelligence-tools.mjs";
import { v2ResultOutput, v2ToolResponse } from "./lib/result-contract.mjs";
import { registerLegacyTool } from "./lib/legacy-contract.mjs";
import { loadWorkspaceAuthority, resolveAuthorizedWorkspace } from "./lib/workspace-authority.mjs";


function advancedActionBlocked(action) {
  return {
    ok: false,
    state: "blocked",
    action,
    blocked_reason: "This advanced action is disabled in this build. Only the Shannon pentest is wired to project policy and authorization receipts so far."
  };
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");
const DISTRIBUTION_ROOT = path.resolve(__dirname, "../..");
async function configuredSemgrepExecutable() {
  const bundle = path.join(DISTRIBUTION_ROOT, "engines", "semgrep-macos-arm64");
  try { await fs.access(path.join(bundle, "payload-manifest.json")); }
  catch { return { executable: "semgrep", source: "development_path" }; }
  try { return { executable: (await resolveBundledSemgrep({ bundleRoot: bundle })).executable, source: "bundled" }; }
  catch { return { executable: path.join(bundle, ".invalid-security-gate-engine"), source: "invalid_bundled" }; }
}
const SEMGREP_ENGINE = await configuredSemgrepExecutable();

const legacyTool = (...args) => registerLegacyTool(server, ...args);
const workspaceAuthority = await loadWorkspaceAuthority();
const resolveWorkspaceRoot = (input) => resolveAuthorizedWorkspace(workspaceAuthority, input);



const server = new McpServer({ name: "security-gate", version: "0.4.0" });

function metadataTool(name, description, fields, handler, failureFields = {}) {
  server.registerTool(name, { description,
    inputSchema: { workspaceRoot: z.string().max(4096).optional() },
    outputSchema: { schema_version: z.literal("metadata-1"), ok: z.boolean(),
      state: z.enum(["completed", "failed"]), verdict: z.literal("unknown"),
      error: z.string().optional(), ...fields }
  }, async (args) => {
    let result;
    try { result = { ...await handler(args), schema_version: "metadata-1", ok: true, state: "completed", verdict: "unknown" }; }
    catch { result = { ...failureFields, schema_version: "metadata-1", ok: false, state: "failed", verdict: "unknown", error: "Workspace metadata could not be safely read or validated. No security conclusion is available." }; }
    return { structuredContent: result, content: [{ type: "text", text: JSON.stringify(result, null, 2) }], isError: !result.ok };
  });
}

metadataTool(
  "handbrake_scan",
  "Read bounded local environment hints and the project policy. dynamic_allowed is true only when no production signal is found and .security-gate.json allows dynamic work; it means not blocked, never authorized, and each run still needs its own receipt. Unsupported, malformed or unsafe inputs fail explicitly; metadata completion is not a security pass.",
  {
    workspaceRoot: z.literal(".").optional(), dynamic_allowed: z.boolean(),
    tier1_static_allowed: z.boolean().optional(), user_message: z.string().optional(),
    reasons: z.array(z.string()).optional(), scanned_keys: z.array(z.string()).optional()
  },
  async (args) => runHandbrakeScan(await resolveWorkspaceRoot(args)),
  { dynamic_allowed: false }
);

metadataTool(
  "project_profile",
  "Read bounded, confined package manifests for coarse stack hints without importing or resolving packages. Invalid metadata fails explicitly. This is not a scan or dynamic-tool authorization.",
  {
    workspaceRoot: z.literal(".").optional(), languages: z.array(z.string()).optional(),
    frameworks: z.array(z.string()).optional(), agentic: z.boolean().optional(), web: z.boolean().optional(),
    recommended_dynamic_engine: z.literal("none").optional(), manifests_inspected: z.array(z.string()).optional(),
    manifests_present: z.array(z.string()).optional(), limitations: z.array(z.string()).optional()
  },
  async (args) => projectProfile(await resolveWorkspaceRoot(args))
);

registerIntelligenceTools(server, { resolveWorkspaceRoot });

legacyTool(
  "deepsec_review",
  "Experimental DeepSec discovery only. Reads bounded local metadata and executable versions. Init and scan are disabled pending a pinned and validated authorization integration; arguments or receipts do not enable them in this build.",
  {
    action: z
      .enum(["status", "install_plan", "init", "scan", "report"])
      .optional()
      .default("status")
      .describe(
        "status = discovery, not readiness; install_plan = limitations; report = local filenames only; init and scan = blocked"
      ),
    workspaceRoot: z
      .string()
      .optional()
      .describe("Optional absolute compatibility selector. It must match the host-configured workspace."),
    limit: z
      .number()
      .int()
      .positive()
      .max(500)
      .optional()
      .describe("Files to include in `pnpm deepsec scan --limit`. Default 50 (calibration). Max 500.")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    const action = args.action ?? "status";
    const limit = args.limit;
    const payload = ["status", "install_plan", "report"].includes(action)
      ? await runDeepSecAction({ workspaceRoot, action, limit })
      : advancedActionBlocked(action);
    return payload;
  }
);

legacyTool(
  "semgrep_scan",
  "Compatibility interface for local Semgrep with bundled offline rules. No Docker or network fallback. Path scans use the shared scope/coverage workflow and store a run; incomplete or failed scans never pass. Prefer security_gate_check for changes and staged scopes.",
  {
    action: z
      .enum(["status", "scan_path", "scan_text"])
      .optional()
      .default("status")
      .describe("status = engine detection; scan_path = scan a file or directory; scan_text = scan an inline snippet (writes a tempfile)"),
    workspaceRoot: z.string().optional().describe("Optional absolute compatibility selector. It must match the host-configured workspace."),
    target_path: z.string().optional().describe("File or directory to scan (defaults to workspaceRoot). Must contain ≤ 5000 files."),
    config: z.string().optional().describe("Deprecated override: only the bundled ruleset is supported. Omit this field; registry and remote configurations are rejected."),
    extra_args: z.array(z.string()).optional().describe("Deprecated. Nonempty extra arguments are rejected, including autofix and target overrides."),
    snippet: z.string().optional().describe("Inline code to scan (only with action=scan_text). Max 200 KB."),
    language: z
      .enum(["javascript", "typescript", "python", "go", "java", "ruby", "php", "c", "cpp", "csharp", "kotlin", "rust"])
      .optional()
      .describe("Language hint for scan_text — controls the tempfile extension Semgrep uses to pick rules.")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    const action = args.action ?? "status";
    const payload = await runSemgrepAction({
      action,
      workspaceRoot,
      target_path: args.target_path,
      config: args.config,
      extra_args: args.extra_args,
      snippet: args.snippet,
      language: args.language,
      executable: SEMGREP_ENGINE.executable
    });
    return payload;
  }
);

legacyTool(
  "shannon_pentest",
  "Tier 2 dynamic pentest through the pinned Shannon release. pentest runs only when the target is literal loopback HTTP(S), no production signal is found, .security-gate.json allows dynamic and external_ai, and a one-time receipt issued by the user in their own terminal matches the target. It starts a run and returns; it never reports a security verdict. Shannon executes real exploits and sends repository source to the user's configured AI provider. Never ask for, create or guess a receipt.",
  {
    action: z
      .enum(["status", "install_plan", "setup", "pentest", "stop", "report"])
      .optional()
      .default("status")
      .describe(
        "status = discovery, or the start job when run_id is given; install_plan = prerequisites; pentest = start an authorized run; stop = stop a run by shannon_workspace; report = local filenames only; setup = blocked, the user runs it"
      ),
    workspaceRoot: z.string().optional().describe("Optional absolute compatibility selector. It must match the host-configured workspace."),
    target_url: z.string().optional().describe("Pentest target. Literal loopback only, for example http://127.0.0.1:3000, and it must be disposable."),
    receipt_id: z.string().optional().describe("One-time receipt ID printed by `security-gate authorize` in the user's own terminal."),
    shannon_workspace: z.string().optional().describe("Value returned by pentest; required for stop."),
    run_id: z.string().optional().describe("With action=status, the start job to read."),
    repo_path: z.string().optional().describe("Deprecated and ignored. Shannon always analyzes the host-configured workspace."),
    dryRun: z.boolean().optional().describe("When true with action=pentest, returns the planned command without consuming a receipt or running anything.")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    return runShannonAction({ workspaceRoot, action: args.action ?? "status", targetUrl: args.target_url, receiptId: args.receipt_id,
      shannonWorkspace: args.shannon_workspace, runId: args.run_id, dryRun: args.dryRun === true, jobManager });
  }
);

legacyTool(
  "llamafirewall_advisor",
  "Metadata-only LlamaFirewall advisor. Reads bounded confined manifests and Python version; never imports packages, installs software or downloads models. A dependency declaration does not prove runtime readiness.",
  {
    action: z
      .enum(["status", "install_plan", "snippet"])
      .optional()
      .default("status")
      .describe("status = detection only; install_plan = Python 3.10+ + pip + venv steps; snippet = copy-paste integration code"),
    workspaceRoot: z.string().optional().describe("Optional absolute compatibility selector. It must match the host-configured workspace.")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    const action = args.action ?? "status";
    const payload = await runLlamaFirewallAction({ workspaceRoot, action });
    return payload;
  }
);

legacyTool(
  "lab_bootstrap",
  "Read-only optional lab discovery. Start, stop and auto-start are disabled pending trusted Compose policy, pinned images and authorized integration validation. No container mutation occurs through this tool in this build.",
  {
    action: z
      .enum(["status", "start", "stop", "install_plan"])
      .optional()
      .default("status")
      .describe("status = version discovery only; install_plan = prerequisites; start and stop = blocked"),
    workspaceRoot: z.string().optional().describe("Optional absolute compatibility selector. It must match the host-configured workspace."),
    autoStartIfReady: z
      .boolean()
      .optional()
      .describe("Deprecated and rejected when true; status never starts containers")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    const action = args.action ?? "status";
    const autoStartIfReady = args.autoStartIfReady === true;
    const payload = (action === "status" && autoStartIfReady) || !["status", "install_plan"].includes(action)
      ? advancedActionBlocked(action)
      : await runLabAction({ repoRoot: PLUGIN_ROOT, workspaceRoot, action, autoStartIfReady: false });
    return payload;
  }
);


server.registerTool("security_gate_status", {
  title: "Security Gate status",
  description: "Read readiness without running tools by default. Explicit probe=true runs a version check and two bounded offline Semgrep fixtures in private temporary storage, not project files.",
  inputSchema: { workspaceRoot: z.string().optional(), probe: z.boolean().optional() },
  outputSchema: { state: z.enum(["ready", "installed_not_ready"]), semgrep: z.string().nullable(), engine_source: z.enum(["bundled", "development_path", "invalid_bundled"]), next_action: z.string(), probe_used: z.boolean(),
    engine_ready: z.boolean(), mcp_verified: z.boolean(), self_check: z.object({ safe: z.string(), vulnerable: z.string(), ruleset_sha256: z.string().nullable() }) }
}, async (args) => {
  // Reaching this handler proves MCP initialization; this flag is not an input argument.
  const result = { ...await getReadiness({ probe: args.probe === true, mcpVerified: true, executable: SEMGREP_ENGINE.executable }), engine_source: SEMGREP_ENGINE.source };
  return { structuredContent: result, content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    ...(args.probe ? { isError: result.state !== "ready" } : {}) };
});

server.registerTool("security_gate_check", {
  title: "Check code with Security Gate",
  description: "Check changes, staged, or workspace scope locally. To recheck an existing run, supply recheck_of and omit scope; its path set and configuration are preserved. Empty scopes never broaden.",
  inputSchema: { workspaceRoot: z.string().optional(), scope: z.enum(["changes", "staged", "workspace"]).optional(), recheck_of: z.string().min(1).max(128).optional() },
  outputSchema: v2ResultOutput
}, async (args) => {
  if (args.recheck_of && args.scope) return v2ToolResponse(createResult({ runId: newRunId(), state: "blocked",
    errors: [{ code: "scope_override", message: "Recheck uses its stored scope. Omit scope or explicitly start a new check." }] }));
  try {
    return v2ToolResponse(args.recheck_of
      ? await recheckWorkspace({ workspaceRoot: await resolveWorkspaceRoot(args), runId: args.recheck_of, executable: SEMGREP_ENGINE.executable })
      : await checkWorkspace({ workspaceRoot: await resolveWorkspaceRoot(args), scope: args.scope ?? "changes", executable: SEMGREP_ENGINE.executable }));
  } catch {
    return v2ToolResponse(createResult({ runId: newRunId(), state: "failed", errors: [{ code: "run_unavailable", message: "The workspace or stored run could not be safely accessed." }] }));
  }
});

server.registerTool("security_gate_report", {
  title: "Render an existing Security Gate report",
  description: "Render a stored run as Markdown, JSON, or self-contained HTML without rescanning.",
  inputSchema: { workspaceRoot: z.string().optional(), run_id: z.string(), format: z.enum(["md", "json", "html"]).optional() },
  outputSchema: { run_id: z.string(), format: z.enum(["md", "json", "html"]), report: z.string().optional(),
    state: z.literal("failed").optional(), verdict: z.literal("unknown").optional(), error: z.string().optional() }
}, async (args) => {
  try {
    const result = await readRun(await resolveWorkspaceRoot(args), args.run_id);
    const report = { run_id: result.run_id, format: args.format ?? "md", report: renderReport(result, args.format ?? "md") };
    return { structuredContent: report, content: [{ type: "text", text: report.report }] };
  } catch {
    const failure = { run_id: "unavailable", format: args.format ?? "md", state: "failed", verdict: "unknown", error: "The stored run could not be safely read, validated or rendered. No scan was started." };
    return { structuredContent: failure, content: [{ type: "text", text: JSON.stringify(failure, null, 2) }], isError: true };
  }
});

const jobManager = createJobManager();
registerManagedJobTools(server, { manager: jobManager, resolveWorkspaceRoot });
// Only local record recovery: no tool discovery, imports, or external probes.
if (workspaceAuthority.root) await jobManager.recover(workspaceAuthority.root);
server.server.onclose = () => { void jobManager.close().catch(() => {}); };
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, async () => {
    try { await jobManager.close(); await server.close(); }
    finally { process.exit(0); }
  });
}

const transport = new StdioServerTransport();
await server.connect(transport);
