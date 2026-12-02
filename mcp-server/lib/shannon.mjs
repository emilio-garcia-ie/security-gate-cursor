import { canonicalRoot, discoverVersion, listConfinedFiles, loopbackTarget } from "@security-gate/core";

export function classifyTarget(targetUrl) {
  if (!targetUrl) return { ok: false, reason: "No target URL provided." };
  try {
    const url = new URL(loopbackTarget(targetUrl));
    return { ok: true, host: url.hostname, scheme: url.protocol, reason: "loopback target" };
  } catch {
    return { ok: false, reason: "Use a literal loopback HTTP(S) address without credentials, query or fragment. Eligibility is not authorization." };
  }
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
    limitation: "Shannon setup and pentesting remain disabled pending a pinned, authorized vendor adapter and integration validation."
  };
}

function installPlan() {
  return { commands: ["Install and start Docker", "Install Node 22+"], privacy: "A future authorized run may send requests only to the receipt-bound loopback target.", limitation: "Security Gate does not install or execute Shannon automatically." };
}

/** @param {any} options */
export async function runShannonAction({ workspaceRoot, action, targetUrl }) {
  if (!["status", "install_plan", "report"].includes(action)) return { ok: false, state: "blocked", action, blocked_reason: "Shannon execution is disabled pending vendor integration validation." };
  const status = await getShannonStatus({ workspaceRoot, targetUrl });
  if (action === "status") return { ok: true, action, status };
  if (action === "install_plan") return { ok: true, action, status, install_plan: installPlan() };
  if (action === "report") {
    const files = await listConfinedFiles(status.workspaceRoot, ".shannon");
    return { ok: true, action, report_dir: ".shannon", files, status };
  }
  return { ok: false, state: "blocked", action, blocked_reason: "Shannon requires a loopback-bound authorization receipt and managed job; it is disabled in this build." };
}
