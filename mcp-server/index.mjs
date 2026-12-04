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
import { auditDependenciesForCheck, checkAgentSecurityForCheck, checkMaliciousPackagesForCheck, checkWorkspace, recheckWorkspace, readRun, renderReport, createJobManager, getReadiness, createResult, newRunId, resolveBundledSemgrep } from "@security-gate/core";
import { registerManagedJobTools } from "./lib/managed-jobs.mjs";
import { registerIntelligenceTools } from "./lib/intelligence-tools.mjs";
import { v2ResultOutput, v2ToolResponse } from "./lib/result-contract.mjs";
import { registerLegacyTool } from "./lib/legacy-contract.mjs";
import { loadWorkspaceAuthority, resolveAuthorizedWorkspace } from "./lib/workspace-authority.mjs";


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
  "Tier 3 deep AI review through the pinned DeepSec release. scan runs only when .security-gate.json allows external_ai, the project's .deepsec scaffold resolves the pinned release, and a one-time receipt issued by the user in their own terminal matches these exact files, their current contents, the provider and the hosts. It starts a review of those files and returns; it never reports a security verdict. DeepSec sends the files, and other project files its agent opens for context, to the user's AI provider and can cost money. Never ask for, create or guess a receipt.",
  {
    action: z
      .enum(["status", "install_plan", "init", "scan", "export", "report"])
      .optional()
      .default("status")
      .describe(
        "status = discovery, or the review job when run_id is given; install_plan = prerequisites; scan = start an authorized review of files; export = render existing findings locally; report = local filenames only; init = blocked, the user runs it"
      ),
    workspaceRoot: z
      .string()
      .optional()
      .describe("Optional absolute compatibility selector. It must match the host-configured workspace."),
    files: z.array(z.string()).max(50).optional().describe("Workspace-relative files to review. Must equal the receipt's file list."),
    provider: z.string().optional().describe("AI provider name exactly as in the receipt, for example anthropic."),
    network: z.array(z.string()).max(20).optional().describe("Provider host names exactly as in the receipt."),
    receipt_id: z.string().optional().describe("One-time receipt ID printed by `security-gate authorize` in the user's own terminal."),
    run_id: z.string().optional().describe("With action=status, the review job to read."),
    max_minutes: z.number().int().min(1).max(120).optional().describe("Stop the review after this many minutes. Default 60."),
    dryRun: z.boolean().optional().describe("When true with action=scan, returns the planned command without consuming a receipt or running anything."),
    limit: z.number().int().positive().max(500).optional().describe("Deprecated and ignored. The receipt's file list is the limit.")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    return runDeepSecAction({ workspaceRoot, action: args.action ?? "status", files: args.files, provider: args.provider, network: args.network,
      receiptId: args.receipt_id, runId: args.run_id, maxMinutes: args.max_minutes, dryRun: args.dryRun === true, jobManager });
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
  "Optional scanner lab: two idle, least-privilege containers (Semgrep and Crucible) with the workspace mounted read-only on a network with no outside access. start runs only when .security-gate.json allows lab and a one-time receipt issued by the user in their own terminal matches the current Compose definition. Starting pulls and builds pinned images through Docker. Never ask for, create or guess a receipt.",
  {
    action: z
      .enum(["status", "start", "stop", "install_plan"])
      .optional()
      .default("status")
      .describe("status = version discovery, or the start job when run_id is given; install_plan = prerequisites; start = authorized pull, build and start; stop = remove the lab containers"),
    workspaceRoot: z.string().optional().describe("Optional absolute compatibility selector. It must match the host-configured workspace."),
    receipt_id: z.string().optional().describe("One-time receipt ID printed by `security-gate authorize --kind lab` in the user's own terminal."),
    run_id: z.string().optional().describe("With action=status, the start job to read."),
    dryRun: z.boolean().optional().describe("When true with action=start, returns the planned command without consuming a receipt or running anything."),
    autoStartIfReady: z
      .boolean()
      .optional()
      .describe("Deprecated and rejected when true; status never starts containers")
  },
  async (args) => {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    return runLabAction({ repoRoot: PLUGIN_ROOT, workspaceRoot, action: args.action ?? "status", autoStartIfReady: args.autoStartIfReady === true,
      receiptId: args.receipt_id, runId: args.run_id, dryRun: args.dryRun === true, jobManager });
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
  description: "Check changes, staged, or workspace scope locally. To recheck an existing run, supply recheck_of and omit scope; its path set and configuration are preserved. Empty scopes never broaden. Optional dependencies=true also checks declared dependencies and returns two separate results: dependency_audit (known advisories) and malicious_packages (packages reported as malware, plus versions published in the last few days). That sends package names and versions to advisory services, so it runs only with networkAllowed=true. Optional guarddog=true adds a heuristic GuardDog scan of direct npm dependencies; the user must have installed the pinned GuardDog version themselves. Optional agents=true also checks this workspace's AI-agent setup (MCP configuration, agent instruction files, agent permissions and hooks) and returns a separate agent_security result; it reads local files only, and looks up pinned MCP packages in malware reports only when dependencies=true and networkAllowed=true are also set.",
  inputSchema: { workspaceRoot: z.string().optional(), scope: z.enum(["changes", "staged", "workspace"]).optional(), recheck_of: z.string().min(1).max(128).optional(),
    dependencies: z.boolean().optional(), networkAllowed: z.literal(true).optional(), guarddog: z.boolean().optional(), min_age_days: z.number().int().min(1).max(90).optional(), agents: z.boolean().optional() },
  outputSchema: v2ResultOutput
}, async (args) => {
  if (args.recheck_of && args.scope) return v2ToolResponse(createResult({ runId: newRunId(), state: "blocked",
    errors: [{ code: "scope_override", message: "Recheck uses its stored scope. Omit scope or explicitly start a new check." }] }));
  try {
    const workspaceRoot = await resolveWorkspaceRoot(args);
    const result = args.recheck_of
      ? await recheckWorkspace({ workspaceRoot, runId: args.recheck_of, executable: SEMGREP_ENGINE.executable })
      : await checkWorkspace({ workspaceRoot, scope: args.scope ?? "changes", executable: SEMGREP_ENGINE.executable });
    // Attached after the code run is stored: the audit is its own run and never alters the code verdict.
    if ((args.guarddog === true || args.min_age_days !== undefined) && args.dependencies !== true) return v2ToolResponse(createResult({ runId: newRunId(), state: "blocked",
      errors: [{ code: "dependencies_required", message: "guarddog and min_age_days apply only with dependencies=true." }] }));
    if (args.dependencies === true) {
      result.dependency_audit = await auditDependenciesForCheck({ workspaceRoot, networkAllowed: args.networkAllowed === true });
      result.malicious_packages = await checkMaliciousPackagesForCheck({ workspaceRoot, networkAllowed: args.networkAllowed === true, guarddog: args.guarddog === true, ...(args.min_age_days ? { minAgeDays: args.min_age_days } : {}) });
    }
    if (args.agents === true) result.agent_security = await checkAgentSecurityForCheck({ workspaceRoot, networkAllowed: args.dependencies === true && args.networkAllowed === true });
    return v2ToolResponse(result);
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
