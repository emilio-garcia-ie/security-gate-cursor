import { canonicalRoot, discoverVersion } from "@security-gate/core";

function installPlan() {
  return {
    commands: ["Install Docker Desktop or Docker Engine", "Install Python 3.10+ if you need optional lab tooling"],
    limitation: "Lab start and stop are disabled until authorization receipts, pinned images, and managed jobs are implemented."
  };
}

/** @param {any} options */
export async function runLabAction({ workspaceRoot, action, autoStartIfReady = false }) {
  if (autoStartIfReady || !["status", "install_plan"].includes(action)) return { ok: false, state: "blocked", action, blocked_reason: "Lab mutations and auto-start remain disabled pending Compose policy and integration validation." };
  const root = await canonicalRoot(workspaceRoot);
  const docker = await discoverVersion("docker", ["--version"], root);
  const python = await discoverVersion("python3", ["--version"], root);
  const status = {
    workspaceRoot: root,
    docker: { available: Boolean(docker), version: docker },
    python: { available: Boolean(python), version: python },
    readiness: "unverified",
    limitation: "Status performs bounded version discovery only; it does not inspect, pull, build, start, or stop containers."
  };
  if (action === "status") return { ok: true, action, ...status, auto_start_performed: false };
  if (action === "install_plan") return { ok: true, action, ...status, install_plan: installPlan() };
  return { ok: false, state: "blocked", action, ...status, blocked_reason: "Lab mutations require a matching authorization receipt and managed job; they are disabled in this build." };
}
