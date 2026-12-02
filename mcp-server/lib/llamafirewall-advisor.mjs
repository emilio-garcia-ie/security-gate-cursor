import { canonicalRoot, discoverVersion } from "@security-gate/core";
import { readConfinedFile } from "../../packages/core/src/storage.mjs";

const AGENT_HINT = /langchain|langgraph|openai|llama[-_]?index|crewai|autogen|smolagents|haystack|\bllm\b/i;

export async function runLlamaFirewallAction({ workspaceRoot, action }) {
  if (!["status", "install_plan", "snippet"].includes(action)) return { ok: false, state: "blocked", action, blocked_reason: "Unknown advisor action." };
  const root = await canonicalRoot(workspaceRoot);
  const manifests = await Promise.all(["requirements.txt", "pyproject.toml", "setup.cfg"].map(async (name) => (await readConfinedFile(root, name, { optional: true, maxBytes: 100000 }))?.toString("utf8") ?? ""));
  const text = manifests.join("\n");
  const python = await discoverVersion("python3", ["--version"], root);
  const status = {
    workspaceRoot: root,
    python: { available: Boolean(python), version: python },
    agentic_signals: { agentic: AGENT_HINT.test(text), evidence: (text.match(AGENT_HINT) ?? []).slice(0, 1) },
    llamafirewall: { declared: /llamafirewall\b/i.test(text), importable: null },
    readiness: "unverified",
    limitation: "Status uses manifest metadata only and never imports LlamaFirewall or downloads a model."
  };
  if (action === "status") return { ok: true, action, status };
  if (action === "install_plan") return { ok: true, action, status, install_plan: { commands: [], limitation: "No reviewed integration version is pinned. Review the upstream API, model-download and provider behavior before a separate installation." } };
  if (action === "snippet") return { ok: true, action, status, snippet: "Integrate LlamaFirewall inside your agent runtime after reviewing its current upstream API and model-download behavior." };
  return { ok: false, state: "blocked", action, blocked_reason: `Unknown action: ${action}` };
}
