import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { canonicalRoot } from "./paths.mjs";
import { readConfinedFile, confinedPath, writeJsonAtomically } from "./storage.mjs";
import { isObject } from "./intelligence.mjs";

// Shannon attacks a target and sends repository source to an AI provider, so it needs both grants.
const OPERATION_KINDS = Object.freeze({ deepsec_scan: ["external_ai"], shannon_pentest: ["dynamic", "external_ai"], lab_start: ["lab"], lab_stop: ["lab"] });
const uuid = (value) => typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
function stableJson(value) {
  if (Array.isArray(value)) return "[" + value.map(stableJson).join(",") + "]";
  if (isObject(value)) return "{" + Object.keys(value).sort().map((key) => JSON.stringify(key) + ":" + stableJson(value[key])).join(",") + "}";
  return JSON.stringify(value);
}
const digest = (value) => crypto.createHash("sha256").update(stableJson(value)).digest("hex");
function permits(policy, operation) {
  if (!Object.hasOwn(OPERATION_KINDS, operation)) throw new Error("Unsupported advanced operation.");
  return OPERATION_KINDS[operation].every((kind) => policy.advanced_actions[kind] === true);
}
/** Where `docker compose up --build` fetches the pinned Semgrep image, Python base image and hashed wheels. */
export const LAB_NETWORK_DESTINATIONS = Object.freeze(["auth.docker.io", "files.pythonhosted.org", "production.cloudflare.docker.com", "pypi.org", "registry-1.docker.io"]);
const LAB_DEFINITION_FILES = Object.freeze(["docker-compose.lab.yml", "docker/lab/crucible/Dockerfile", "docker/lab/crucible/requirements.lock"]);
/** Hash the lab's Compose file and image recipe so a receipt cannot outlive an edit to either. */
export async function labComposeBinding(pluginRoot) {
  const hash = crypto.createHash("sha256");
  for (const relative of LAB_DEFINITION_FILES) {
    const bytes = await readConfinedFile(await canonicalRoot(pluginRoot), relative, { maxBytes: 1_000_000 });
    hash.update(relative).update("\0").update(String(bytes.length)).update("\0").update(bytes);
  }
  return "lab-compose-sha256:" + hash.digest("hex");
}
export function validateProjectPolicy(value) {
  if (!isObject(value) || value.schema_version !== 1 || Object.keys(value).some((key) => !["schema_version", "advanced_actions"].includes(key)) || !isObject(value.advanced_actions) || Object.entries(value.advanced_actions).some(([key, enabled]) => !["dynamic", "external_ai", "lab"].includes(key) || typeof enabled !== "boolean")) throw new Error("Invalid project policy schema or unknown key.");
  return { policy: value, hash: digest(value) };
}
export async function readProjectPolicy(root) {
  try { return { ...validateProjectPolicy(JSON.parse((await readConfinedFile(root, ".security-gate.json", { maxBytes: 100000 })).toString("utf8"))), path: ".security-gate.json" }; }
  catch { throw new Error("A readable, confined, schema-valid project policy is required."); }
}
export function loopbackTarget(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error("A loopback target URL is required."); }
  if (!["http:", "https:"].includes(url.protocol) || !["127.0.0.1", "[::1]"].includes(url.hostname) || url.username || url.password || url.hash || url.search) throw new Error("Target must use a literal loopback address without credentials, query or fragment.");
  return url.href;
}
function stringList(value, maximum) {
  return Array.isArray(value) && value.length <= maximum && value.every((item) => typeof item === "string" && item.length > 0 && item.length <= 500 && !/[\u0000-\u001f]/.test(item)) && new Set(value).size === value.length;
}
/** @param {any} input */
async function binding({ workspaceRoot, operation, target = null, fileManifest = [], provider = null, networkDestinations = [], disposableTarget = false }) {
  if (!Object.hasOwn(OPERATION_KINDS, operation)) throw new Error("Unsupported operation.");
  if (!stringList(fileManifest, 200) || !stringList(networkDestinations, 20)) throw new Error("Invalid file manifest or network destinations.");
  if (operation === "lab_stop") throw new Error("Stopping the lab reduces exposure and needs no receipt.");
  if (operation === "lab_start") {
    // The receipt is bound to the exact Compose definition the user reviewed, not to workspace files.
    if (typeof target !== "string" || !/^lab-compose-sha256:[a-f0-9]{64}$/.test(target) || fileManifest.length || provider !== null || disposableTarget !== false ||
      JSON.stringify([...networkDestinations].sort()) !== JSON.stringify(LAB_NETWORK_DESTINATIONS)) throw new Error("Lab receipts must bind the reviewed Compose definition and its exact image and package sources.");
    return { workspace_root: workspaceRoot, operation, target, file_manifest: [], provider: null, network_destinations: [...LAB_NETWORK_DESTINATIONS], disposable_target: false };
  }
  if (operation === "shannon_pentest") {
    loopbackTarget(target);
    if (disposableTarget !== true) throw new Error("An explicit disposable-target declaration is required.");
    const hostname = new URL(target).hostname.replace(/^\[|\]$/g, "");
    if (networkDestinations.length !== 1 || networkDestinations[0] !== hostname) throw new Error("Dynamic network consent must match the loopback target.");
  } else {
    if (typeof provider !== "string" || !/^[A-Za-z0-9._-]{1,100}$/.test(provider) || !fileManifest.length || !networkDestinations.length || networkDestinations.some((host) => !/^[A-Za-z0-9.-]+$/.test(host))) throw new Error("External AI requires a provider, nonempty file manifest and exact network hosts.");
  }
  const files = [];
  for (const relative of [...fileManifest].sort()) {
    const bytes = await readConfinedFile(workspaceRoot, relative, { maxBytes: 1_000_000 });
    files.push({ path: relative, sha256: crypto.createHash("sha256").update(bytes).digest("hex") });
  }
  // Store the normalised URL so "http://127.0.0.1:3000" and ".../" bind to the same target.
  return { workspace_root: workspaceRoot, operation, target: operation === "shannon_pentest" ? loopbackTarget(target) : target, file_manifest: files, provider, network_destinations: [...networkDestinations].sort(), disposable_target: disposableTarget };
}
function validateReceipt(receipt, expectedId, now) {
  const fields = ["schema_version", "receipt_id", "workspace_root", "operation", "target", "file_manifest", "provider", "network_destinations", "disposable_target", "policy_hash", "binding_hash", "issued_at", "expires_at"];
  if (!isObject(receipt) || receipt.schema_version !== 2 || receipt.receipt_id !== expectedId || !uuid(receipt.receipt_id) || fields.some((field) => !Object.hasOwn(receipt, field)) || Object.keys(receipt).some((field) => !fields.includes(field))) throw new Error("Invalid authorization receipt schema or ID.");
  const issued = Date.parse(receipt.issued_at), expires = Date.parse(receipt.expires_at);
  if (!Number.isFinite(now) || !Number.isFinite(issued) || !Number.isFinite(expires) || typeof receipt.issued_at !== "string" || typeof receipt.expires_at !== "string" || expires <= issued || expires - issued > 900000 || issued > now) throw new Error("Invalid receipt timestamps.");
  if (new Date(issued).toISOString() !== receipt.issued_at || new Date(expires).toISOString() !== receipt.expires_at) throw new Error("Receipt timestamps must be canonical ISO dates.");
  if (expires <= now) throw new Error("Authorization receipt has expired.");
}

/** Local confirmation binds policy and exact source bytes. Host approval is still required. */
/** @param {any} options */
export async function issueAuthorizationReceipt({ ttlMs = 300000, isInteractive = () => Boolean(process.stdin.isTTY && process.stdout.isTTY), confirm, now = Date.now, ...input }) {
  if (isInteractive() !== true) throw new Error("Authorization requires an interactive terminal.");
  if (typeof confirm !== "function") throw new Error("Explicit confirmation of the disclosure is required.");
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 900000) throw new Error("Invalid receipt lifetime.");
  const root = await canonicalRoot(input.workspaceRoot);
  const policy = await readProjectPolicy(root);
  if (!permits(policy.policy, input.operation)) throw new Error("Project policy does not permit this operation.");
  const bound = await binding({ ...input, workspaceRoot: root });
  if (await confirm({ ...bound, policy_hash: policy.hash, ttl_ms: ttlMs, cost: OPERATION_KINDS[input.operation].includes("external_ai") ? "External model charges are unknown and may be incurred." : "No external AI requested.",
    disclosure: input.operation === "shannon_pentest" ? "Shannon runs real exploits against the target and sends repository source to the AI provider configured in Shannon. Security Gate cannot restrict which provider that is."
      : input.operation === "lab_start" ? "Docker pulls one pinned image, builds one image from a pinned base and hashed packages, and starts two idle containers with this workspace mounted read-only on a network with no outside access."
        : "DeepSec reviews the listed files, but it is an agent that can also open other files in this project for context, and their contents go to the named provider too. In a real run it opened about 20 other project files.", host_approval_required: true }) !== true) throw new Error("Authorization was not confirmed.");
  // Reject edits occurring while the user reviews the disclosure.
  if ((await readProjectPolicy(root)).hash !== policy.hash || stableJson(await binding({ ...input, workspaceRoot: root })) !== stableJson(bound)) throw new Error("Policy or source files changed during confirmation.");
  const issued = now();
  const receipt = { schema_version: 2, receipt_id: crypto.randomUUID(), ...bound, policy_hash: policy.hash, binding_hash: digest(bound), issued_at: new Date(issued).toISOString(), expires_at: new Date(issued + ttlMs).toISOString() };
  validateReceipt(receipt, receipt.receipt_id, issued);
  const receiptPath = path.join(root, ".security-gate/receipts", receipt.receipt_id + ".json");
  await writeJsonAtomically(receiptPath, receipt, { workspaceRoot: root });
  return { receipt, receiptPath };
}

/** @param {any} options */
export async function consumeAuthorizationReceipt({ receiptId, now = Date.now, ...input }) {
  if (!uuid(receiptId)) throw new Error("Invalid receipt ID.");
  const root = await canonicalRoot(input.workspaceRoot);
  const relative = ".security-gate/receipts/" + receiptId + ".json";
  const bytes = await readConfinedFile(root, relative, { maxBytes: 200000 });
  const receipt = JSON.parse(bytes.toString("utf8"));
  validateReceipt(receipt, receiptId, now());
  const stat = await fs.lstat(await confinedPath(root, relative));
  if (process.platform !== "win32" && (stat.mode & 0o077)) throw new Error("Receipt permissions must be owner-only.");
  const policy = await readProjectPolicy(root);
  if (policy.hash !== receipt.policy_hash || !permits(policy.policy, input.operation)) throw new Error("Authorization receipt does not match current policy.");
  const expected = await binding({ ...input, workspaceRoot: root });
  for (const [key, value] of Object.entries(expected)) if (stableJson(receipt[key]) !== stableJson(value)) throw new Error("Authorization receipt does not match " + key + ".");
  if (receipt.binding_hash !== digest(expected)) throw new Error("Receipt content binding changed.");
  const marker = await confinedPath(root, relative + ".consumed");
  let handle;
  try { handle = await fs.open(marker, "wx", 0o600); }
  catch { throw new Error("Authorization receipt was already consumed or its marker is unavailable."); }
  try { await handle.writeFile(JSON.stringify({ receipt_id: receiptId, receipt_sha256: crypto.createHash("sha256").update(bytes).digest("hex"), consumed_at: new Date(now()).toISOString() })); await handle.sync(); }
  finally { await handle.close(); }
  return { ...receipt, consumed_at: new Date(now()).toISOString() };
}
