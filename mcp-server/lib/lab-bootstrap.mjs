import path from "node:path";
import { canonicalRoot, consumeAuthorizationReceipt, discoverVersion, labComposeBinding, LAB_NETWORK_DESTINATIONS, readProjectPolicy, runCommand } from "@security-gate/core";

const COMPOSE_FILE = "docker-compose.lab.yml";
// The lab services sit behind a non-default profile so a bare `docker compose up` never starts them.
const PROFILE = "unsupported-experimental";
const LIMITATION = "The Semgrep image is pinned by digest and the Crucible image is built from a digest-pinned base with hashed packages, for linux/arm64 only. Starting pulls and builds through Docker. The containers are idle sandboxes with the workspace mounted read-only on a network with no outside access. Security Gate's own tests use a stand-in for Docker; a real start was checked by hand on macOS arm64 only.";

function installPlan() {
  return {
    commands: ["Install Docker Desktop or Docker Engine and start it",
      'Add .security-gate.json: {"schema_version":1,"advanced_actions":{"dynamic":false,"external_ai":false,"lab":true}}',
      "Before each start, in your own terminal: security-gate authorize --kind lab"],
    limitation: "Security Gate never installs Docker or issues a receipt on your behalf. The lab runs only from a source checkout that contains docker-compose.lab.yml."
  };
}

const blocked = (action, blocked_reason) => ({ ok: false, state: "blocked", action, blocked_reason });
const failed = (action, blocked_reason) => ({ ok: false, state: "failed", action, blocked_reason });

function composeArgs(repoRoot, rest) {
  return ["compose", "-f", path.join(repoRoot, COMPOSE_FILE), "--profile", PROFILE, ...rest];
}

function composeEnv(root) {
  const env = { LAB_WORKSPACE: root };
  for (const key of ["HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"]) if (typeof process.env[key] === "string" && process.env[key]) env[key] = process.env[key];
  return env;
}

async function policyAllowsLab(root) {
  try { return (await readProjectPolicy(root)).policy.advanced_actions.lab === true; }
  catch { return false; }
}

async function start({ repoRoot, root, receiptId, dryRun, jobManager, commands }) {
  const action = "start";
  if (!await policyAllowsLab(root)) return blocked(action, "Project policy does not allow this. Set lab to true in .security-gate.json.");
  let binding;
  try { binding = await labComposeBinding(repoRoot); }
  catch { return blocked(action, "The lab Compose definition is not available in this install. The lab runs only from a source checkout."); }
  const args = composeArgs(repoRoot, ["up", "-d", "--build"]);
  const display = ["docker", ...args].map((part) => part.split(repoRoot).join("<plugin>"));
  if (dryRun === true) return { ok: true, action, dry_run: true, planned_command: display, compose_binding: binding, network_destinations: [...LAB_NETWORK_DESTINATIONS], limitation: LIMITATION };
  if (!receiptId) return blocked(action, "A one-time authorization receipt is required. In your own terminal run: security-gate authorize --kind lab, then pass its receipt_id.");
  if (!jobManager) return blocked(action, "Managed job support is unavailable in this server.");
  try {
    await consumeAuthorizationReceipt({ workspaceRoot: root, receiptId, operation: "lab_start", target: binding, fileManifest: [], provider: null, networkDestinations: [...LAB_NETWORK_DESTINATIONS], disposableTarget: false });
  } catch {
    return blocked(action, "The authorization receipt is missing, expired, already used, or does not match the current Compose definition and policy. Issue a new one in your own terminal.");
  }
  let job;
  try {
    job = await jobManager.start({ workspaceRoot: root, operation: "lab_start", command: commands.docker, args, env: composeEnv(root), timeoutMs: 900_000, maxOutputBytes: 200_000, longRunning: true });
  } catch {
    return failed(action, "The lab start job could not be created. The receipt was used; issue a new one.");
  }
  return { ok: true, action, job: { run_id: job.run_id, state: job.state }, compose_binding: binding,
    next_step: "This started the pull, build and start; it has not finished. Check it with action=status and run_id. Stop the lab with action=stop.",
    limitation: LIMITATION };
}

/** Stopping removes containers and the lab network. It reduces exposure, so it needs policy but no receipt. */
async function stop({ repoRoot, root, commands }) {
  const action = "stop";
  if (!await policyAllowsLab(root)) return blocked(action, "Project policy does not allow the lab here, so Security Gate will not run Docker. Stop it yourself with docker compose down.");
  try { await labComposeBinding(repoRoot); }
  catch { return blocked(action, "The lab Compose definition is not available in this install."); }
  let execution;
  try { execution = await runCommand({ command: commands.docker, args: composeArgs(repoRoot, ["down"]), cwd: root, env: composeEnv(root), timeoutMs: 120_000, maxOutputBytes: 100_000 }); }
  catch { execution = { ok: false }; }
  return execution.ok ? { ok: true, action, stopped: true } : failed(action, "Docker did not confirm the lab stopped. Check with: docker compose ls");
}

async function jobView(root, jobManager, runId) {
  const record = await jobManager.read(root, runId);
  if (record.operation !== "lab_start") throw new Error("Not a lab job.");
  const tail = (text) => text.split(root).join(".").slice(-2000);
  return { run_id: record.run_id, state: record.state, reason: record.reason, exit_code: record.exit_code, stdout_tail: tail(record.logs.stdout), stderr_tail: tail(record.logs.stderr) };
}

/** @param {any} options */
export async function runLabAction({ repoRoot, workspaceRoot, action, autoStartIfReady = false, receiptId, runId, dryRun, jobManager, commands = { docker: "docker" } }) {
  // Rejected before any workspace read or capability probe.
  if (autoStartIfReady) return blocked(action, "Auto-start is not supported. Starting the lab always needs an explicit start with a receipt.");
  if (!["status", "install_plan", "start", "stop"].includes(action)) return blocked(action, "Unsupported lab action.");
  if (action === "start" && !receiptId && dryRun !== true) return blocked(action, "A one-time authorization receipt is required. In your own terminal run: security-gate authorize --kind lab, then pass its receipt_id.");
  const root = await canonicalRoot(workspaceRoot);
  if (action === "start") return start({ repoRoot, root, receiptId, dryRun, jobManager, commands });
  if (action === "stop") return stop({ repoRoot, root, commands });
  const docker = await discoverVersion("docker", ["--version"], root);
  const python = await discoverVersion("python3", ["--version"], root);
  const status = {
    workspaceRoot: root,
    docker: { available: Boolean(docker), version: docker },
    python: { available: Boolean(python), version: python },
    readiness: "unverified",
    limitation: "Status performs bounded version discovery only; it does not inspect, pull, build, start, or stop containers."
  };
  if (action === "install_plan") return { ok: true, action, ...status, install_plan: installPlan() };
  if (runId === undefined) return { ok: true, action, ...status, auto_start_performed: false };
  if (!jobManager) return blocked(action, "Managed job support is unavailable in this server.");
  return { ok: true, action, ...status, auto_start_performed: false, job: await jobView(root, jobManager, runId) };
}
