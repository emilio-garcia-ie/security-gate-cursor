import os from "node:os";
import path from "node:path";
import { canonicalRoot, consumeAuthorizationReceipt, confinedPresence, listConfinedFiles, readProjectPolicy, runCommand } from "@security-gate/core";
import { readConfinedFile } from "../../packages/core/src/storage.mjs";

/**
 * The one DeepSec release this build may run. The user installs it with
 * `npx deepsec@2.3.16 init`; before every run the scaffold's lockfile must
 * name this version with this registry hash.
 */
export const DEEPSEC_PIN = Object.freeze({
  package: "deepsec",
  version: "2.3.16",
  integrity: "sha512-zqqDaQjGSxlrRd7wAOawatPgFrI2QdsPuMMAkL96dTAz+WU3xG5dhlLFozp5kZHhvwtijtwC05Id2l27QiIY+g=="
});
const SPEC = `${DEEPSEC_PIN.package}@${DEEPSEC_PIN.version}`;
const CREDENTIAL_KEYS = ["AI_GATEWAY_API_KEY", "VERCEL_OIDC_TOKEN", "ANTHROPIC_AUTH_TOKEN"];
// Names the user may have configured DeepSec to read. Values are forwarded only to an authorized DeepSec job.
const FORWARDED_ENV = ["HOME", "TMPDIR", ...CREDENTIAL_KEYS, "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "OPENAI_API_KEY"];
const MAX_FILES = 50;
const LIMITATION = "The DeepSec version and registry hash are checked against the scaffold's lockfile; installed files are not re-hashed and DeepSec's own dependencies are not pinned by Security Gate. DeepSec is a coding agent with shell access. It reviews the listed files but can open other project files for context and send them to the AI provider too; the file list limits what is reviewed, not what is read. Cost is bounded only by the file list and the time limit. Security Gate's own tests use a stand-in; one real run (2026-12-04) started correctly but did not complete its review.";

async function status(workspaceRoot) {
  const root = await canonicalRoot(workspaceRoot);
  const envBytes = await readConfinedFile(root, ".deepsec/.env.local", { optional: true, maxBytes: 100000 });
  const envText = envBytes?.toString("utf8") ?? "";
  const sources = Object.fromEntries(CREDENTIAL_KEYS.filter((key) => process.env[key] || new RegExp(`^${key}=`, "m").test(envText)).map((key) => [key, process.env[key] ? "process_env" : ".deepsec/.env.local"]));
  const scaffoldExists = await confinedPresence(root, ".deepsec", "directory");
  let pnpm = null;
  try {
    const result = await runCommand({ command: "pnpm", args: ["--version"], cwd: scaffoldExists ? path.join(root, ".deepsec") : os.tmpdir(),
      env: { ...(process.env.HOME ? { HOME: process.env.HOME } : {}), ...PNPM_ENV }, timeoutMs: 5000, maxOutputBytes: 4096 });
    pnpm = result.ok ? result.stdout.trim() || null : null;
  } catch (error) { if (error.code !== "ENOENT" && error.code !== "EACCES") throw error; }
  return {
    workspaceRoot: root,
    node: { version: process.version, satisfies22: Number(process.versions.node.split(".")[0]) >= 22 },
    pnpm: { available: Boolean(pnpm), version: pnpm },
    scaffold: { exists: scaffoldExists, package_json: await confinedPresence(root, ".deepsec/package.json", "file"), env_file: envBytes !== null },
    credentials: { available: Object.keys(sources).length > 0, sources, checked_keys: CREDENTIAL_KEYS },
    readiness: "unverified",
    limitation: "Discovery only. A review also needs project policy, a pinned scaffold and a one-time authorization receipt."
  };
}

function installPlan() {
  return {
    commands: ["Install Node 22+ and pnpm", `Run in your own terminal, from the project root: npx ${SPEC} init --max-cost-usd 20`,
      'Add .security-gate.json: {"schema_version":1,"advanced_actions":{"dynamic":false,"external_ai":true,"lab":false}}',
      "Before each review, in your own terminal: security-gate authorize --kind external-ai --files src/a.js,src/b.js --provider PROVIDER --network PROVIDER_HOST"],
    privacy: "DeepSec sends the files named in the receipt to the AI provider you configured. The init wizard itself scans and reviews the whole repository unless you cap it.",
    limitation: "Security Gate never runs init, stores provider credentials, or issues a receipt on your behalf."
  };
}

const blocked = (action, blocked_reason) => ({ ok: false, state: "blocked", action, blocked_reason });
const failed = (action, blocked_reason) => ({ ok: false, state: "failed", action, blocked_reason });

// pnpm 10+ refuses to run, or tries to switch versions, when a package.json names another package
// manager or pnpm version. This repository says npm and DeepSec's scaffold pins an older pnpm, so
// every pnpm call here asks it to ignore that check instead of failing or downloading pnpm.
const PNPM_ENV = { pnpm_config_pm_on_fail: "ignore" };

function vendorEnv() {
  const env = { ...PNPM_ENV };
  for (const key of FORWARDED_ENV) if (typeof process.env[key] === "string" && process.env[key]) env[key] = process.env[key];
  return env;
}

async function policyAllowsExternalAi(root) {
  try { return (await readProjectPolicy(root)).policy.advanced_actions.external_ai === true; }
  catch { return false; }
}

/** The scaffold's pnpm lockfile must resolve DeepSec to the pinned version and hash, and to no other version. */
export function lockfilePinsDeepsec(lockText) {
  const entries = [...lockText.matchAll(/^ {2}'?deepsec@([^':\s(]+)[^:\n]*'?:\s*\n\s+resolution:\s*\{[^}\n]*integrity:\s*([^,}\s]+)/gm)];
  return entries.length === 1 && entries[0][1] === DEEPSEC_PIN.version && entries[0][2] === DEEPSEC_PIN.integrity;
}

async function pinnedScaffold(root) {
  try { return lockfilePinsDeepsec((await readConfinedFile(root, ".deepsec/pnpm-lock.yaml", { maxBytes: 5_000_000 })).toString("utf8")); }
  catch { return false; }
}

/** Relative, plain file paths only: no options, lists or traversal can be smuggled into --files. */
function validFiles(files) {
  return Array.isArray(files) && files.length > 0 && files.length <= MAX_FILES && new Set(files).size === files.length &&
    files.every((file) => typeof file === "string" && /^[A-Za-z0-9_@][A-Za-z0-9_@.+/ -]{0,400}$/.test(file) && !file.split("/").includes("..") && !file.startsWith(".deepsec/"));
}

export function deepsecArgs({ root, files }) {
  return ["--dir", path.join(root, ".deepsec"), "exec", "deepsec", "process", "--files", [...files].sort().join(",")];
}

async function scan({ workspaceRoot, files, provider, network, receiptId, maxMinutes = 60, dryRun, jobManager, commands }) {
  const action = "scan";
  // Rejected before any workspace read, capability probe or receipt lookup.
  if (!validFiles(files)) return blocked(action, `Pass files: 1 to ${MAX_FILES} workspace-relative paths without commas or "..". DeepSec reviews these, and may read other project files for context.`);
  if (typeof provider !== "string" || !/^[A-Za-z0-9._-]{1,100}$/.test(provider) || !Array.isArray(network) || !network.length || network.some((host) => typeof host !== "string" || !/^[A-Za-z0-9.-]{1,253}$/.test(host))) return blocked(action, "Pass provider (for example anthropic) and network (the provider host names) exactly as they appear in the receipt.");
  if (!Number.isSafeInteger(maxMinutes) || maxMinutes < 1 || maxMinutes > 120) return blocked(action, "max_minutes must be between 1 and 120.");
  const root = await canonicalRoot(workspaceRoot);
  if (!await policyAllowsExternalAi(root)) return blocked(action, "Project policy does not allow this. Set external_ai to true in .security-gate.json.");
  if (!await pinnedScaffold(root)) return blocked(action, `No pinned DeepSec scaffold was found. .deepsec/pnpm-lock.yaml must resolve ${SPEC} with the reviewed registry hash. Create it yourself with: npx ${SPEC} init`);
  const display = ["pnpm", ...deepsecArgs({ root, files })].map((part) => part.split(root).join("."));
  if (dryRun === true) return { ok: true, action, dry_run: true, planned_command: display, files: [...files].sort(), pinned: { ...DEEPSEC_PIN }, limitation: LIMITATION };
  if (!receiptId) return blocked(action, `A one-time authorization receipt is required. In your own terminal run: security-gate authorize --kind external-ai --files ${[...files].sort().join(",")} --provider ${provider} --network ${network.join(",")}, then pass its receipt_id.`);
  if (!jobManager) return blocked(action, "Managed job support is unavailable in this server.");
  try {
    await consumeAuthorizationReceipt({ workspaceRoot: root, receiptId, operation: "deepsec_scan", fileManifest: files, provider, networkDestinations: network });
  } catch {
    return blocked(action, "The authorization receipt is missing, expired, already used, or does not match these exact files, their current contents, the provider, the hosts and the current policy. Issue a new one in your own terminal.");
  }
  let job;
  try {
    job = await jobManager.start({ workspaceRoot: root, operation: "deepsec_scan", command: commands.pnpm, args: deepsecArgs({ root, files }),
      env: vendorEnv(), timeoutMs: maxMinutes * 60_000, maxOutputBytes: 200_000, longRunning: true });
  } catch {
    return failed(action, "The DeepSec job could not be created. The receipt was used; issue a new one.");
  }
  return { ok: true, action, job: { run_id: job.run_id, state: job.state }, files: [...files].sort(), pinned: { ...DEEPSEC_PIN },
    next_step: `This started the review; it has not finished. Check it with action=status and run_id. It is stopped after ${maxMinutes} minutes; cancel sooner with security_gate_cancel. When it ends, use action=export, then action=report.`,
    limitation: LIMITATION };
}

async function jobView(root, jobManager, runId) {
  const record = await jobManager.read(root, runId);
  if (record.operation !== "deepsec_scan") throw new Error("Not a DeepSec job.");
  const tail = (text) => text.split(root).join(".").slice(-2000);
  // DeepSec exits 1 both when it produced findings and when a review batch failed (for example, the
  // model could not be reached). Its output tells the two apart; a failed batch is never read as a result.
  const batchFailed = /errored batches:\s*[1-9]|agent failure/i.test(record.logs.stdout.replace(/\u001b\[[0-9;]*m/g, ""));
  const note = record.state === "running" ? "Still running." : record.exit_code === 0 ? "DeepSec ended and reported no new findings for these files. This is not a security guarantee."
    : record.exit_code === 1 && batchFailed ? "DeepSec did not complete the review: at least one batch failed (see stdout_tail). This is not a clean review, and any findings are partial."
    : record.exit_code === 1 ? "DeepSec ended and reported at least one new finding. Export and read the findings." : "DeepSec did not finish normally. No conclusion is available.";
  return { run_id: record.run_id, state: record.state, reason: record.reason, exit_code: record.exit_code, note, stdout_tail: tail(record.logs.stdout), stderr_tail: tail(record.logs.stderr) };
}

/** Local only: renders findings DeepSec already produced. No model call, so no receipt. */
async function exportFindings({ workspaceRoot, commands }) {
  const action = "export";
  const root = await canonicalRoot(workspaceRoot);
  if (!await policyAllowsExternalAi(root)) return blocked(action, "Project policy does not allow DeepSec here. Set external_ai to true in .security-gate.json.");
  if (!await pinnedScaffold(root)) return blocked(action, `No pinned DeepSec scaffold was found. .deepsec/pnpm-lock.yaml must resolve ${SPEC} with the reviewed registry hash.`);
  let execution;
  try { execution = await runCommand({ command: commands.pnpm, args: ["--dir", path.join(root, ".deepsec"), "exec", "deepsec", "export", "--format", "md-dir", "--out", "./findings"], cwd: root, env: vendorEnv(), timeoutMs: 120_000, maxOutputBytes: 200_000 }); }
  catch { execution = { ok: false }; }
  return execution.ok ? { ok: true, action, exported: true, report_dir: ".deepsec/findings" } : failed(action, "DeepSec did not complete the export.");
}

/** @param {any} options */
export async function runDeepSecAction({ workspaceRoot, action, files, provider, network, receiptId, runId, maxMinutes, dryRun, jobManager, commands = { pnpm: "pnpm" } }) {
  if (action === "init") return blocked(action, `Run the setup wizard yourself in a terminal: npx ${SPEC} init. It collects credentials and reviews the whole repository, so Security Gate never runs it.`);
  if (action === "scan") return scan({ workspaceRoot, files, provider, network, receiptId, maxMinutes, dryRun, jobManager, commands });
  if (action === "export") return exportFindings({ workspaceRoot, commands });
  if (!["status", "install_plan", "report"].includes(action)) return blocked(action, "Unsupported DeepSec action.");
  const current = await status(workspaceRoot);
  if (action === "status") {
    if (runId === undefined) return { ok: true, action, status: current };
    if (!jobManager) return blocked(action, "Managed job support is unavailable in this server.");
    return { ok: true, action, status: current, job: await jobView(current.workspaceRoot, jobManager, runId) };
  }
  if (action === "install_plan") return { ok: true, action, status: current, install_plan: installPlan() };
  const entries = await listConfinedFiles(current.workspaceRoot, ".deepsec/findings");
  return { ok: true, action, status: current, findings_present: entries.length > 0, finding_files: entries.sort() };
}
