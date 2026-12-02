import { canonicalRoot, discoverVersion, confinedPresence, listConfinedFiles } from "@security-gate/core";
import { readConfinedFile } from "../../packages/core/src/storage.mjs";

const CREDENTIAL_KEYS = ["AI_GATEWAY_API_KEY", "VERCEL_OIDC_TOKEN", "ANTHROPIC_AUTH_TOKEN"];

async function status(workspaceRoot) {
  const root = await canonicalRoot(workspaceRoot);
  const envBytes = await readConfinedFile(root, ".deepsec/.env.local", { optional: true, maxBytes: 100000 });
  const envText = envBytes?.toString("utf8") ?? "";
  const sources = Object.fromEntries(CREDENTIAL_KEYS.filter((key) => process.env[key] || new RegExp(`^${key}=`, "m").test(envText)).map((key) => [key, process.env[key] ? "process_env" : ".deepsec/.env.local"]));
  const pnpm = await discoverVersion("pnpm", ["--version"], root);
  return {
    workspaceRoot: root,
    node: { version: process.version, satisfies22: Number(process.versions.node.split(".")[0]) >= 22 },
    pnpm: { available: Boolean(pnpm), version: pnpm },
    scaffold: { exists: await confinedPresence(root, ".deepsec", "directory"), package_json: await confinedPresence(root, ".deepsec/package.json", "file"), env_file: envBytes !== null },
    credentials: { available: Object.keys(sources).length > 0, sources, checked_keys: CREDENTIAL_KEYS },
    readiness: "unverified",
    limitation: "DeepSec execution remains disabled pending a pinned, authorized vendor adapter and integration validation."
  };
}

function installPlan() {
  return {
    commands: [],
    privacy: "DeepSec may send the explicitly authorized source-file manifest to an external AI provider.",
    limitation: "No reviewed vendor toolchain is pinned in this build. Installation and execution remain unavailable."
  };
}

/** @param {any} options */
export async function runDeepSecAction({ workspaceRoot, action }) {
  if (!["status", "install_plan", "report"].includes(action)) return { ok: false, state: "blocked", action, blocked_reason: "DeepSec execution is disabled pending vendor integration validation." };
  const current = await status(workspaceRoot);
  if (action === "status") return { ok: true, action, status: current };
  if (action === "install_plan") return { ok: true, action, status: current, install_plan: installPlan() };
  if (action === "report") {
    const entries = await listConfinedFiles(current.workspaceRoot, ".deepsec/findings");
    return { ok: true, action, status: current, findings_present: entries.length > 0, finding_files: entries.sort() };
  }
  return { ok: false, state: "blocked", action, blocked_reason: "DeepSec execution requires an authorization receipt and managed job; it is disabled in this build." };
}
