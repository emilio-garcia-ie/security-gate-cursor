import path from "node:path";
import { canonicalRoot, consumeAuthorizationReceipt, discoverVersion, listConfinedFiles, loopbackTarget, readProjectPolicy, runCommand } from "@security-gate/core";
import { runHandbrakeScan, BLOCK_MESSAGE } from "./handbrake.mjs";

/**
 * The one Shannon release this build may run. The integrity value is the npm
 * registry's sha512 for the 3.6.1 tarball and is rechecked before every run.
 * The worker image is a tag chosen by that CLI release, not a digest.
 */
export const SHANNON_PIN = Object.freeze({
  package: "@keygraph/shannon",
  version: "3.6.1",
  integrity: "sha512-TvANcHBGP981yQneuVxvLO3+P/qteW76ktoONWPF7pdEI0HJEi6CVSRa5GOyAiwtIIIPjRgmH+VLYP4DjSE7xA==",
  worker_image: "keygraph/shannon:3.6.1"
});
const SPEC = `${SHANNON_PIN.package}@${SHANNON_PIN.version}`;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHANNON_WORKSPACE = /^security-gate-[0-9a-f]{8}$/;
const LIMITATION = "The Shannon CLI version and its tarball hash are pinned. Its npm dependencies and the worker image tag are resolved by that release and are not pinned by digest. Shannon sends repository source to the AI provider configured in Shannon. A real run has not been validated by Security Gate's own tests.";

export function classifyTarget(targetUrl) {
  if (!targetUrl) return { ok: false, reason: "No target URL provided." };
  try {
    const url = new URL(loopbackTarget(targetUrl));
    return { ok: true, host: url.hostname, scheme: url.protocol, reason: "loopback target" };
  } catch {
    return { ok: false, reason: "Use a literal loopback HTTP(S) address without credentials, query or fragment. Eligibility is not authorization." };
  }
}

/** Shannon's worker runs in a container, where the host's loopback is host.docker.internal. */
export function containerTarget(targetUrl) {
  const url = new URL(loopbackTarget(targetUrl));
  url.hostname = "host.docker.internal";
  return url.href;
}

export function shannonWorkspaceName(receiptId) {
  if (!UUID.test(receiptId ?? "")) throw new Error("Invalid receipt ID.");
  return `security-gate-${receiptId.slice(0, 8)}`;
}

/** Arguments only; never a shell string. Results are copied into the project's .shannon folder. */
export function pentestArgs({ root, targetUrl, shannonWorkspace }) {
  return ["--yes", SPEC, "start", "-u", containerTarget(targetUrl), "-r", root, "-w", shannonWorkspace, "-o", path.join(root, ".shannon")];
}

/** Credentials stay in Shannon's own config under HOME; no provider key is forwarded. */
function vendorEnv() {
  const env = {};
  for (const key of ["HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"]) if (typeof process.env[key] === "string" && process.env[key]) env[key] = process.env[key];
  return env;
}

export async function getShannonStatus({ workspaceRoot, targetUrl }) {
  const root = await canonicalRoot(workspaceRoot);
  const docker = await discoverVersion("docker", ["--version"], root);
  const npx = await discoverVersion("npx", ["--version"], root);
  return {
    ok: true,
    workspaceRoot: root,
    docker: { available: Boolean(docker), version: docker },
    node: { version: process.version, satisfies22: Number(process.versions.node.split(".")[0]) >= 22 },
    npx: { available: Boolean(npx), version: npx },
    credentials: { available: Boolean(process.env.ANTHROPIC_API_KEY || (process.env.ANTHROPIC_AUTH_TOKEN && process.env.ANTHROPIC_BASE_URL)), sources: [] },
    target: classifyTarget(targetUrl),
    readiness: "unverified",
    limitation: "Discovery only. A pentest also needs project policy, no production signals and a one-time authorization receipt."
  };
}

function installPlan() {
  return {
    commands: ["Install and start Docker", "Install Node 22+", `Run in your own terminal: npx ${SPEC} setup`,
      'Add .security-gate.json: {"schema_version":1,"advanced_actions":{"dynamic":true,"external_ai":true,"lab":false}}',
      "Before each run, in your own terminal: security-gate authorize --kind dynamic --target http://127.0.0.1:PORT --disposable-target true"],
    privacy: "Shannon attacks only the receipt-bound loopback target, and sends repository source to the AI provider you configured in Shannon.",
    limitation: "Security Gate never installs Shannon, stores provider credentials, or issues a receipt on your behalf."
  };
}

const blocked = (action, blocked_reason) => ({ ok: false, state: "blocked", action, blocked_reason });
const failed = (action, blocked_reason) => ({ ok: false, state: "failed", action, blocked_reason });

async function policyAllowsShannon(root) {
  try {
    const { policy } = await readProjectPolicy(root);
    return policy.advanced_actions.dynamic === true && policy.advanced_actions.external_ai === true;
  } catch { return false; }
}

async function pentest({ workspaceRoot, targetUrl, receiptId, dryRun, jobManager, commands }) {
  const action = "pentest";
  // Rejected before any workspace read, capability probe or receipt lookup.
  if (!classifyTarget(targetUrl).ok) return blocked(action, "Target must be a literal loopback HTTP(S) address (127.0.0.1 or [::1]) without credentials, query or fragment.");
  const root = await canonicalRoot(workspaceRoot);
  const handbrake = /** @type {any} */ (await runHandbrakeScan(root));
  if (handbrake.reasons.length) return blocked(action, BLOCK_MESSAGE);
  if (!await policyAllowsShannon(root)) return blocked(action, "Project policy does not allow this. Shannon needs both dynamic and external_ai set to true in .security-gate.json.");
  const target = loopbackTarget(targetUrl);
  const display = (shannonWorkspace) => ["npx", ...pentestArgs({ root, targetUrl: target, shannonWorkspace })].map((part) => part.split(root).join("."));
  if (dryRun === true) return { ok: true, action, dry_run: true, planned_command: display("security-gate-00000000"), container_target: containerTarget(target), pinned: { ...SHANNON_PIN }, limitation: LIMITATION };
  if (!receiptId) return blocked(action, `A one-time authorization receipt is required. In your own terminal run: security-gate authorize --kind dynamic --target ${target} --disposable-target true, then pass its receipt_id.`);
  if (!jobManager) return blocked(action, "Managed job support is unavailable in this server.");
  try {
    await consumeAuthorizationReceipt({ workspaceRoot: root, receiptId, operation: "shannon_pentest", target, fileManifest: [], networkDestinations: [new URL(target).hostname.replace(/^\[|\]$/g, "")], disposableTarget: true });
  } catch {
    return blocked(action, "The authorization receipt is missing, expired, already used, or does not match this target and the current policy. Issue a new one in your own terminal.");
  }
  // The receipt is spent from here on: any failure below needs a fresh one.
  let integrity = null;
  try {
    const view = await runCommand({ command: commands.npm, args: ["view", SPEC, "dist.integrity"], cwd: root, env: vendorEnv(), timeoutMs: 30_000, maxOutputBytes: 4096 });
    if (view.ok) integrity = view.stdoutBuffer.toString("utf8").trim();
  } catch { /* Reported below as an unverifiable pin. */ }
  if (integrity !== SHANNON_PIN.integrity) return failed(action, "The pinned Shannon release could not be verified against the npm registry, so nothing was run. The receipt was used; issue a new one after checking your network and npm.");
  const shannonWorkspace = shannonWorkspaceName(receiptId);
  let job;
  try {
    job = await jobManager.start({ workspaceRoot: root, operation: "shannon_pentest", command: commands.npx,
      args: pentestArgs({ root, targetUrl: target, shannonWorkspace }), env: vendorEnv(), timeoutMs: 290_000, maxOutputBytes: 200_000 });
  } catch {
    return failed(action, "The Shannon start job could not be created. The receipt was used; issue a new one.");
  }
  return { ok: true, action, job: { run_id: job.run_id, state: job.state }, shannon_workspace: shannonWorkspace, container_target: containerTarget(target), pinned: { ...SHANNON_PIN },
    next_step: "This started Shannon; it has not finished. Check the start job with action=status and run_id. A full run takes about 1 to 1.5 hours and writes to .shannon. Stop it with action=stop and shannon_workspace.",
    limitation: LIMITATION };
}

async function jobView(root, jobManager, runId) {
  const record = await jobManager.read(root, runId);
  if (record.operation !== "shannon_pentest") throw new Error("Not a Shannon job.");
  const tail = (text) => text.split(root).join(".").slice(-2000);
  return { run_id: record.run_id, state: record.state, reason: record.reason, exit_code: record.exit_code, stdout_tail: tail(record.logs.stdout), stderr_tail: tail(record.logs.stderr) };
}

async function stop({ workspaceRoot, shannonWorkspace, commands }) {
  const action = "stop";
  if (!SHANNON_WORKSPACE.test(shannonWorkspace ?? "")) return blocked(action, "Pass the shannon_workspace value returned when the pentest started.");
  const root = await canonicalRoot(workspaceRoot);
  if (!await policyAllowsShannon(root)) return blocked(action, "Project policy does not allow Shannon here, so Security Gate will not run it. Stop it yourself with: npx " + SPEC + " stop " + shannonWorkspace);
  let execution;
  try { execution = await runCommand({ command: commands.npx, args: ["--yes", SPEC, "stop", shannonWorkspace, "--yes"], cwd: root, env: vendorEnv(), timeoutMs: 120_000, maxOutputBytes: 100_000 }); }
  catch { execution = { ok: false }; }
  return execution.ok ? { ok: true, action, shannon_workspace: shannonWorkspace, stopped: true }
    : failed(action, "Shannon did not confirm the stop. Check with: npx " + SPEC + " scans");
}

/** @param {any} options */
export async function runShannonAction({ workspaceRoot, action, targetUrl, receiptId, shannonWorkspace, runId, dryRun, jobManager, commands = { npx: "npx", npm: "npm" } }) {
  if (action === "setup") return blocked(action, `Run the credential wizard yourself in a terminal: npx ${SPEC} setup. Security Gate never handles provider credentials.`);
  if (action === "pentest") return pentest({ workspaceRoot, targetUrl, receiptId, dryRun, jobManager, commands });
  if (action === "stop") return stop({ workspaceRoot, shannonWorkspace, commands });
  if (!["status", "install_plan", "report"].includes(action)) return blocked(action, "Unsupported Shannon action.");
  const status = await getShannonStatus({ workspaceRoot, targetUrl });
  if (action === "status") {
    if (runId === undefined) return { ok: true, action, status };
    if (!jobManager) return blocked(action, "Managed job support is unavailable in this server.");
    return { ok: true, action, status, job: await jobView(status.workspaceRoot, jobManager, runId) };
  }
  if (action === "install_plan") return { ok: true, action, status, install_plan: installPlan() };
  const files = await listConfinedFiles(status.workspaceRoot, ".shannon");
  return { ok: true, action, report_dir: ".shannon", files, status };
}
