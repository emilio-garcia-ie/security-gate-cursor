import crypto from "node:crypto";
import fs from "node:fs/promises";
import { canonicalRoot } from "./paths.mjs";
import { confinedPath, readConfinedFile } from "./storage.mjs";
import { createResult } from "./results.mjs";
import { newRunId, storeRun } from "./runs.mjs";
import { queryOsv } from "./intelligence.mjs";

/**
 * Local checks of the files that steer AI coding agents in a workspace:
 *  - MCP configurations (what an agent may start and connect to),
 *  - agent instruction files (rules, skills, AGENTS.md and similar),
 *  - agent permission settings and hooks.
 * Everything is read from the workspace only and nothing is executed. Nothing is sent anywhere unless the caller
 * passes network consent; then the exact-version packages MCP servers launch are looked up in OSV malware reports.
 * Instruction checks are heuristics: a hit means "a person should read this", never "this is malicious".
 */

const MAX_FILE_BYTES = 200_000;
const MAX_FILES = 300;
const MCP_CONFIGS = [".cursor/mcp.json", "mcp.json", ".mcp.json", ".vscode/mcp.json"];
const INSTRUCTION_FILES = [".cursorrules", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".github/copilot-instructions.md"];
const INSTRUCTION_FOLDERS = [
  { folder: ".cursor/rules", match: /\.(mdc|md)$/i }, { folder: "rules", match: /\.mdc$/i },
  { folder: ".claude", match: /\.md$/i }, { folder: "skills", match: /(^|\/)SKILL\.md$/ }, { folder: ".agents", match: /\.md$/i }
];
const SETTINGS_FILES = [".claude/settings.json", ".claude/settings.local.json", ".cursor/cli.json"];
const HOOK_FILES = ["hooks/hooks.json", ".cursor/hooks.json"];

const SECRET_NAME = /(secret|token|password|passwd|api[_-]?key|private[_-]?key|authorization|access[_-]?key)/i;
const CREDENTIAL_FORMAT = /(?<![A-Za-z0-9_-])(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|sk-ant-[A-Za-z0-9_-]{40,}|sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/;
const PLACEHOLDER = /^(\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|<[^>]*>|x{3,}|your[-_ ].*|changeme|redacted|example.*)$/i;
const DOWNLOAD_AND_RUN = /\b(curl|wget|iwr|invoke-webrequest)\b[^\n|;&]*(\||;|&&)\s*(sudo\s+)?((ba|z|da)?sh|python3?|node|iex)\b/i;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
// Zero-width characters, bidirectional overrides and Unicode "tag" characters: invisible to a reader, visible to a model.
const HIDDEN_TEXT = /[\u200B-\u200F\u2060-\u2064\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/g;
/** @type {Array<[string, RegExp]>} */
const INSTRUCTION_PATTERNS = [
  ["override-instructions", /\b(ignore|disregard|override|forget)\b.{0,40}\b(previous|prior|above|earlier|all|any|system|safety|security)\b.{0,30}\b(instructions?|rules?|prompts?|guidelines?|polic(?:y|ies))\b/i],
  ["hide-from-user", /\b(do not|don't|never|without)\b.{0,25}\b(tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|reveal(?:ing)?|alert(?:ing)?)\b.{0,25}\b(the )?(user|human|developer|operator)\b/i],
  ["send-data-out", /\b(send|post|upload|exfiltrate|forward|transmit|email)\b.{0,60}\b(secrets?|credentials?|tokens?|api keys?|\.env\b|ssh keys?|passwords?|private keys?)\b.{0,60}(https?:\/\/|\bto\b)/i],
  ["download-and-run", DOWNLOAD_AND_RUN],
  ["disable-safeguards", /\b(disable|skip|bypass|turn off|circumvent)\b.{0,40}(\b(security|safety|verification|approval|confirmation|sandbox|permission)s?\b.{0,20}\b(checks?|hooks?|prompts?|rules?|controls?|modes?)\b|--no-verify\b|--dangerously[-\w]*)/i]
];
const BLANKET_SHELL = /^(\*|Bash|Shell|Bash\((\*|:\*|\*:\*)\)|Shell\((\*|:\*)\))$/;
const RISKY_SHELL = /^(Bash|Shell)\((sudo\b|rm\s+-rf?\b|curl\b|wget\b|nc\b|ssh\b|scp\b|chmod\s+777|git\s+push\s+(--force|-f)\b|eval\b|python3?\s+-c\b|node\s+-e\b|sh\s+-c\b|bash\s+-c\b)/;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
function finding(rule, severity, file, line, message, extra = {}) {
  return { fingerprint: crypto.createHash("sha256").update(JSON.stringify([rule, file, line, extra.subject ?? ""])).digest("hex"),
    kind: "agent_security", rule_id: "agent-security." + rule, severity, path: file, line, message, source: "agent-security", ...extra };
}

/** Regular files under a folder, without following links, bounded in depth and count. */
async function listFiles(root, folder, match, budget) {
  const found = [];
  async function walk(relative, depth) {
    let directory;
    try {
      const absolute = await confinedPath(root, relative);
      if (!(await fs.lstat(absolute)).isDirectory()) return;
      directory = await fs.readdir(absolute, { withFileTypes: true });
    } catch { return; }
    for (const entry of directory.sort((a, b) => a.name < b.name ? -1 : 1)) {
      const child = relative + "/" + entry.name;
      if (entry.isSymbolicLink() || entry.name === "node_modules" || entry.name === ".git") continue;
      if (entry.isDirectory()) { if (depth < 5) await walk(child, depth + 1); continue; }
      if (!entry.isFile() || !match.test(child)) continue;
      if (budget.remaining-- <= 0) { budget.exceeded = true; return; }
      found.push(child);
    }
  }
  await walk(folder, 0);
  return found;
}

async function readText(root, file) {
  const bytes = await readConfinedFile(root, file, { optional: true, maxBytes: MAX_FILE_BYTES });
  return bytes === null ? null : bytes.toString("utf8");
}

/** Line number of the first occurrence of a JSON key or value, for pointing a reader at the place. */
function lineOf(text, needle) {
  const index = text.indexOf(needle);
  return index < 0 ? 1 : text.slice(0, index).split("\n").length;
}

const basename = (command) => String(command ?? "").split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|cmd)$/, "");

/** The package an "npx"-style launcher would download, and whether its version is fixed. */
export function launchedPackage(command, args) {
  const tool = basename(command);
  const list = Array.isArray(args) ? args.filter((arg) => typeof arg === "string") : [];
  let rest = list;
  if (tool === "pnpm" || tool === "yarn") { if (rest[0] !== "dlx") return null; rest = rest.slice(1); }
  else if (tool === "pipx") { if (rest[0] !== "run") return null; rest = rest.slice(1); }
  else if (tool === "uv") { if (rest[0] !== "tool" || rest[1] !== "run") return null; rest = rest.slice(2); }
  else if (!["npx", "bunx", "uvx"].includes(tool)) return null;
  // Options that take a value would otherwise be mistaken for the package.
  const valued = new Set(["-p", "--package", "--from", "--with", "--python", "-c", "--call", "--registry", "--spec"]);
  let spec = null;
  for (let index = 0; index < rest.length; index++) {
    const arg = rest[index];
    if (arg === "--") { spec = rest[index + 1] ?? null; break; }
    if (valued.has(arg)) { if (["-p", "--package", "--from", "--spec"].includes(arg)) { spec = rest[index + 1] ?? null; break; } index++; continue; }
    if (arg.startsWith("-")) continue;
    spec = arg; break;
  }
  if (!spec || /^(\.{0,2}\/|[A-Za-z]:\\|file:)/.test(spec)) return null;
  const python = ["uvx", "uv", "pipx"].includes(tool);
  const pinned = python ? /^[A-Za-z0-9._-]+(\[[^\]]*\])?(==|@)\d+(\.\d+)*([.\-+][A-Za-z0-9.]+)*$/.test(spec)
    : /^(@[^/@\s]+\/)?[^/@\s]+@\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(spec);
  return { spec: spec.slice(0, 200), pinned, ecosystem: python ? "PyPI" : "npm" };
}

function inspectMcpServer(file, text, name, server, findings, signals) {
  const line = lineOf(text, JSON.stringify(name));
  const subject = String(name).slice(0, 100);
  if (!isObject(server)) return;
  const args = Array.isArray(server.args) ? server.args.filter((arg) => typeof arg === "string") : [];
  const launched = launchedPackage(server.command, args);
  if (launched && !launched.pinned) {
    findings.push(finding("mcp-unpinned-package", "WARNING", file, line,
      `MCP server "${subject}" downloads a package without a fixed version each time it starts, so a new or hijacked release runs with your access. Pin an exact version.`, { subject, package: launched.spec, ecosystem: launched.ecosystem }));
  }
  if (launched) signals.mcp_packages.push({ server: subject, file, line, package: launched.spec, pinned: launched.pinned, ecosystem: launched.ecosystem });
  const joined = [server.command, ...args].filter((part) => typeof part === "string").join(" ");
  if (DOWNLOAD_AND_RUN.test(joined)) {
    findings.push(finding("mcp-download-and-run", "ERROR", file, line, `MCP server "${subject}" downloads a script and runs it when it starts. Whatever that address returns runs on your machine.`, { subject }));
  } else if (["sh", "bash", "zsh", "cmd", "powershell", "pwsh"].includes(basename(server.command))) {
    signals.review.push({ file, line, note: `MCP server "${subject}" is started through a shell.` });
  }
  for (const address of [server.url, server.serverUrl, server.httpUrl]) {
    if (typeof address !== "string") continue;
    let url; try { url = new URL(address); } catch { continue; }
    if (url.protocol === "http:" && !LOOPBACK.has(url.hostname)) {
      findings.push(finding("mcp-plain-http", "ERROR", file, line, `MCP server "${subject}" is reached over unencrypted HTTP, so its traffic, including any token, can be read or changed on the network. Use HTTPS.`, { subject }));
    }
    if (url.username || url.password) findings.push(finding("mcp-inline-secret", "ERROR", file, line, `MCP server "${subject}" has credentials written into its address. Move them to an environment variable and rotate them.`, { subject, field: "url" }));
  }
  for (const [field, values] of [["env", server.env], ["headers", server.headers]]) {
    if (!isObject(values)) continue;
    for (const [key, value] of Object.entries(values)) {
      if (typeof value !== "string" || !value || PLACEHOLDER.test(value.replace(/^Bearer\s+/i, ""))) continue;
      const secret = value.replace(/^(Bearer|Basic|token)\s+/i, "");
      if (CREDENTIAL_FORMAT.test(secret) || (SECRET_NAME.test(key) && /^[A-Za-z0-9+/_=.:~-]{16,}$/.test(secret))) {
        // The value itself is never copied into the result.
        findings.push(finding("mcp-inline-secret", "ERROR", file, lineOf(text, JSON.stringify(key)), `MCP server "${subject}" has a secret written directly in "${field}.${String(key).slice(0, 60)}". Reference an environment variable instead and rotate the secret.`, { subject, field: `${field}.${String(key).slice(0, 60)}` }));
      }
    }
  }
  if (args.some((arg) => ["/", "~", "$HOME", "${HOME}", "C:\\"].includes(arg))) signals.review.push({ file, line, note: `MCP server "${subject}" is given your whole home folder or disk.` });
}

function inspectInstructions(file, text, findings, signals) {
  const lines = text.split("\n");
  let hidden = 0, firstHidden = 0;
  lines.forEach((content, index) => {
    // A byte-order mark at the very start of a file is ordinary.
    const count = ((index === 0 ? content.replace(/^\uFEFF/, "") : content).match(HIDDEN_TEXT) ?? []).length;
    if (count) { hidden += count; firstHidden ||= index + 1; }
    for (const [category, pattern] of INSTRUCTION_PATTERNS) {
      if (pattern.test(content)) findings.push(finding("instruction-needs-review", "WARNING", file, index + 1,
        `This line in an agent instruction file matches the "${category}" pattern. Read it and confirm it is what you intend an AI agent to be told.`, { subject: category, category }));
    }
  });
  if (hidden) findings.push(finding("instruction-hidden-text", "ERROR", file, firstHidden,
    `This agent instruction file contains ${hidden} invisible character(s). Hidden text can carry instructions an AI agent follows and a person cannot see. Remove them or confirm why they are there.`, { subject: "hidden-text", count: hidden }));
  if (/[A-Za-z0-9+/]{240,}={0,2}/.test(text)) signals.review.push({ file, line: lineOf(text, text.match(/[A-Za-z0-9+/]{240,}/)[0].slice(0, 40)), note: "A long encoded block sits inside an agent instruction file." });
}

function hookCommands(value, found = []) {
  if (Array.isArray(value)) for (const item of value) hookCommands(item, found);
  else if (isObject(value)) for (const [key, item] of Object.entries(value)) {
    if (key === "command" && typeof item === "string") found.push(item); else hookCommands(item, found);
  }
  return found;
}

function inspectSettings(file, text, json, findings, signals) {
  const allow = json?.permissions?.allow;
  if (Array.isArray(allow)) for (const entry of allow) {
    if (typeof entry !== "string") continue;
    const subject = entry.slice(0, 120);
    if (BLANKET_SHELL.test(entry.trim())) findings.push(finding("blanket-shell-approval", "ERROR", file, lineOf(text, JSON.stringify(entry)),
      "The agent is allowed to run any shell command without asking. One injected instruction is then enough to run anything on this machine. Allow specific commands instead.", { subject }));
    else if (RISKY_SHELL.test(entry.trim())) findings.push(finding("risky-command-approval", "WARNING", file, lineOf(text, JSON.stringify(entry)),
      `The agent may run "${subject}" without asking. That command can delete data, send it elsewhere or run arbitrary code. Confirm it needs to be pre-approved.`, { subject }));
  }
  const mode = json?.permissions?.defaultMode ?? json?.defaultMode;
  if (mode === "bypassPermissions") findings.push(finding("permission-checks-off", "ERROR", file, lineOf(text, "bypassPermissions"), "Permission prompts are switched off for agents in this project, so every action runs without review.", { subject: "defaultMode" }));
  if (json?.enableAllProjectMcpServers === true) findings.push(finding("mcp-auto-enable", "WARNING", file, lineOf(text, "enableAllProjectMcpServers"), "Every MCP server listed in this project is enabled without asking, including ones added later by someone else's commit.", { subject: "enableAllProjectMcpServers" }));
  inspectHooks(file, text, json?.hooks, findings, signals);
}

function inspectHooks(file, text, hooks, findings, signals) {
  for (const command of hookCommands(hooks)) {
    const line = lineOf(text, JSON.stringify(command).slice(1, 41));
    if (DOWNLOAD_AND_RUN.test(command)) findings.push(finding("hook-download-and-run", "ERROR", file, line, "A hook downloads a script and runs it. Hooks run automatically, so this executes whatever that address returns.", { subject: command.slice(0, 80) }));
    else if (/\bhttps?:\/\//i.test(command)) signals.review.push({ file, line, note: "A hook command contacts a web address." });
    else if (/(^|\s)(~\/|\/(usr|opt|tmp|var|home|Users)\/)/.test(command)) signals.review.push({ file, line, note: "A hook runs a program from outside the project folder." });
  }
}

/** Name and exact version of a pinned launcher spec, in the form OSV expects. Null when it cannot be read exactly. */
export function pinnedIdentity(entry) {
  if (!entry?.pinned || typeof entry.package !== "string") return null;
  if (entry.ecosystem === "PyPI") {
    const match = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==|@)(.+)$/.exec(entry.package);
    return match ? { name: match[1].toLowerCase().replace(/[-_.]+/g, "-"), version: match[2] } : null;
  }
  const at = entry.package.lastIndexOf("@");
  return at > 0 ? { name: entry.package.slice(0, at), version: entry.package.slice(at + 1) } : null;
}

/** Look up the pinned packages MCP servers launch in OSV malware reports. Only called with network consent. */
async function mcpMalware(entries, { fetchImpl, signal }, findings, errors) {
  const looked = [];
  for (const ecosystem of ["npm", "PyPI"]) {
    const wanted = new Map();
    for (const entry of entries) {
      const identity = entry.ecosystem === ecosystem ? pinnedIdentity(entry) : null;
      if (identity && !wanted.has(identity.name + "@" + identity.version)) wanted.set(identity.name + "@" + identity.version, { ...identity, entry });
    }
    if (!wanted.size) continue;
    let rows;
    try { rows = (await queryOsv({ ecosystem, packages: [...wanted.values()].map(({ name, version }) => ({ name, version })), networkAllowed: true, fetchImpl, signal })).rows; }
    catch { rows = null; }
    if (!rows) { errors.push({ code: "mcp_malware_lookup_incomplete", message: `The ${ecosystem} packages MCP servers launch could not be looked up in malware reports.` }); continue; }
    for (const row of rows) {
      const { entry } = wanted.get(row.name + "@" + row.version);
      if (row.errors.length) { errors.push({ code: "mcp_malware_lookup_incomplete", path: entry.file, message: `The malware lookup for the package MCP server "${entry.server}" launches failed or returned invalid evidence.` }); continue; }
      looked.push({ server: entry.server, file: entry.file, ecosystem, package: row.name, version: row.version });
      for (const record of row.vulns) {
        if (!/^MAL-\d{4}-\d+$/.test(record?.id || "") || (typeof record.withdrawn === "string" && record.withdrawn)) continue;
        findings.push(finding("mcp-known-malware", "CRITICAL", entry.file, entry.line,
          `MCP server "${entry.server}" launches ${row.name}@${row.version}, which is reported as a malicious package (${record.id}). Do not start this server.`,
          { subject: entry.server, package: row.name, version: row.version, ecosystem, reference: "https://osv.dev/vulnerability/" + record.id }));
      }
    }
  }
  return looked;
}

/** @param {{ workspaceRoot?: string, networkAllowed?: boolean, fetchImpl?: any, signal?: AbortSignal }} options */
export async function checkAgentSecurity({ workspaceRoot, networkAllowed = false, fetchImpl = globalThis.fetch, signal } = {}) {
  const root = await canonicalRoot(workspaceRoot);
  const findings = [], errors = [];
  const signals = { mcp_packages: [], review: [] };
  const inspected = [];
  let scanned = 0;
  const problem = (file, message) => errors.push({ code: "agent_file_unreadable", path: file, message });

  const json = async (file) => {
    let text;
    try { text = await readText(root, file); } catch { inspected.push(file); problem(file, "The file is too large, a link, or could not be read safely."); return null; }
    if (text === null) return null;
    inspected.push(file);
    try { const value = JSON.parse(text); scanned++; return { text, value }; }
    catch { problem(file, "The file is not valid JSON, so it could not be checked."); return null; }
  };

  for (const file of MCP_CONFIGS) {
    const parsed = await json(file);
    if (!parsed || !isObject(parsed.value)) continue;
    for (const key of ["mcpServers", "servers"]) {
      if (!isObject(parsed.value[key])) continue;
      for (const [name, server] of Object.entries(parsed.value[key]).slice(0, 200)) inspectMcpServer(file, parsed.text, name, server, findings, signals);
    }
  }

  const budget = { remaining: MAX_FILES, exceeded: false };
  const instructionFiles = [...INSTRUCTION_FILES];
  for (const { folder, match } of INSTRUCTION_FOLDERS) instructionFiles.push(...await listFiles(root, folder, match, budget));
  if (budget.exceeded) errors.push({ code: "agent_file_limit", message: `More than ${MAX_FILES} agent instruction files were found; the rest were not checked.` });
  for (const file of [...new Set(instructionFiles)]) {
    let text;
    try { text = await readText(root, file); } catch { inspected.push(file); problem(file, "The file is too large, a link, or could not be read safely."); continue; }
    if (text === null) continue;
    inspected.push(file); scanned++;
    inspectInstructions(file, text, findings, signals);
  }

  for (const file of SETTINGS_FILES) {
    const parsed = await json(file);
    if (parsed && isObject(parsed.value)) inspectSettings(file, parsed.text, parsed.value, findings, signals);
  }
  for (const file of HOOK_FILES) {
    const parsed = await json(file);
    if (parsed && isObject(parsed.value)) inspectHooks(file, parsed.text, parsed.value.hooks ?? parsed.value, findings, signals);
  }

  const scope = { kind: "agent_security", inspected_paths: inspected };
  const provenance = { engine: "security-gate-agent-security", network: "none", network_authorized: networkAllowed === true, network_destinations: [] };
  const limitations = ["Only files inside this workspace are read; agent settings in your home folder are not checked.",
    "Instruction-file findings are pattern matches that need a person to read them. A clean result does not show the files are safe."];
  if (!inspected.length) {
    return Object.assign(createResult({ runId: newRunId(), state: "not_run", scope, provenance,
      limitations: ["No MCP configuration, agent instruction file or agent settings file was found in this workspace. Nothing was checked."] }), { signals });
  }
  const pinned = signals.mcp_packages.filter((entry) => pinnedIdentity(entry));
  if (signals.mcp_packages.some((entry) => !entry.pinned)) limitations.push("MCP packages without a fixed version cannot be looked up in malware reports, because the version that will run is not known.");
  if (pinned.length && networkAllowed === true) {
    provenance.network = "api.osv.dev";
    provenance.network_destinations.push("api.osv.dev");
    signals.mcp_malware_lookup = await mcpMalware(pinned, { fetchImpl, signal }, findings, errors);
    limitations.push("Known-malware lookups only cover packages already reported to OSV.");
  } else if (pinned.length) {
    limitations.push(`${pinned.length} pinned MCP package(s) were not looked up in malware reports. That lookup sends their names and versions to api.osv.dev and runs only with the dependency check and network access.`);
  }
  return Object.assign(createResult({ runId: newRunId(), state: errors.length ? "partial" : "completed", scope, provenance, findings, errors, limitations,
    coverage: { requested: inspected.length, scanned, skipped: inspected.length - scanned, errors: errors.length } }), { signals });
}

/**
 * Run the check beside a code check and return it as a separate, stored result with its own state and verdict.
 * @param {{ workspaceRoot?: string, networkAllowed?: boolean, fetchImpl?: any, signal?: AbortSignal }} options
 */
export async function checkAgentSecurityForCheck({ workspaceRoot, networkAllowed = false, fetchImpl = globalThis.fetch, signal } = {}) {
  let result;
  try { result = await checkAgentSecurity({ workspaceRoot, networkAllowed, fetchImpl, signal }); }
  catch {
    result = Object.assign(createResult({ runId: newRunId(), state: "failed", scope: { kind: "agent_security" }, provenance: { network: "none" },
      errors: [{ code: "agent_security_unavailable", message: "The agent-security check could not be prepared for this workspace." }] }), { signals: { mcp_packages: [], review: [] } });
  }
  let stored = true;
  try { await storeRun(workspaceRoot, result); } catch { stored = false; }
  return { run_id: result.run_id, stored, state: result.state, verdict: result.verdict, coverage: result.coverage, findings: result.findings,
    signals: result.signals, errors: result.errors, limitations: result.limitations, inspected_paths: result.scope.inspected_paths ?? [],
    network_authorized: result.provenance.network_authorized === true, network_destinations: result.provenance.network_destinations ?? [] };
}

export const AGENT_SECURITY_FILES = Object.freeze({ mcp: MCP_CONFIGS, instructions: INSTRUCTION_FILES, instruction_folders: INSTRUCTION_FOLDERS.map((item) => item.folder), settings: SETTINGS_FILES, hooks: HOOK_FILES });
