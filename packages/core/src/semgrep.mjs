import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand, parseCommandJson, redact } from "./execution.mjs";
import { createResult } from "./results.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "./paths.mjs";

const DEFAULT_RULESET = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../rules/default.yml");

export class SemgrepContractError extends Error {
  constructor(message) {
    super(message);
    this.name = "SemgrepContractError";
  }
}

export async function rulesetProvenance(config = DEFAULT_RULESET) {
  const content = await fs.readFile(config);
  return { path: path.basename(config), sha256: (await import("node:crypto")).createHash("sha256").update(content).digest("hex") };
}

// Files Semgrep targets for each language the bundled rules may name, as observed with the real engine.
// Dockerfile rules target the exact name "Dockerfile" and the .dockerfile extension, not "Dockerfile.dev".
const js = { extensions: [".cjs", ".js", ".jsx", ".mjs"] }, ts = { extensions: [".ts", ".tsx"] }, py = { extensions: [".py", ".pyi"] };
const LANGUAGE_TARGETS = Object.freeze({
  javascript: js, js, typescript: ts, ts, python: py, python2: py, python3: py, py,
  go: { extensions: [".go"] }, java: { extensions: [".java"] }, php: { extensions: [".php"] },
  yaml: { extensions: [".yml", ".yaml"] },
  dockerfile: { extensions: [".dockerfile"], names: ["Dockerfile"] }
});
// These languages match text in any file, so with one such rule every selected file must be scanned.
const EVERY_FILE_LANGUAGES = new Set(["regex", "generic"]);

/**
 * Which files the ruleset can apply to: { all, extensions, names }, or null when that cannot be
 * established (a rule without an inline language list, a language not in the table, or a rule limited
 * by `paths:` while no rule covers every file). Null means no file may be called "not applicable".
 */
export function rulesetApplicability(rulesetText) {
  const rules = rulesetText.match(/^\s*-\s+id:/gm) ?? [];
  const declared = rulesetText.match(/^\s*languages:.*$/gm) ?? [];
  const lists = [...rulesetText.matchAll(/^\s*languages:\s*\[([^\]\n]*)\]\s*$/gm)];
  if (!rules.length || declared.length !== rules.length || lists.length !== rules.length) return null;
  const extensions = new Set(), names = new Set();
  let all = false;
  for (const [, list] of lists) {
    const languages = list.split(",").map((name) => name.trim().replace(/^["']|["']$/g, "").toLowerCase()).filter(Boolean);
    if (!languages.length) return null;
    for (const language of languages) {
      if (EVERY_FILE_LANGUAGES.has(language)) { all = true; continue; }
      if (!Object.hasOwn(LANGUAGE_TARGETS, language)) return null;
      for (const extension of LANGUAGE_TARGETS[language].extensions ?? []) extensions.add(extension);
      for (const name of LANGUAGE_TARGETS[language].names ?? []) names.add(name);
    }
  }
  // A path-limited rule applies to fewer files than its language suggests; that is only safe to ignore
  // when another rule already requires every file to be scanned.
  if (!all && /^\s{4}paths:\s*$/m.test(rulesetText)) return null;
  return { all, extensions, names };
}

/** Extensions the ruleset can apply to, or null when unknown or when it applies to every file. */
export function rulesetExtensions(rulesetText) {
  const applicability = rulesetApplicability(rulesetText);
  return applicability && !applicability.all ? applicability.extensions : null;
}

/** True only when no bundled rule could have applied to this file. Any doubt counts as a scan failure. */
async function notApplicable(root, file, applicability) {
  if (!applicability || applicability.all) return false;
  if (applicability.names.has(path.basename(file))) return false;
  const extension = path.extname(file).toLowerCase();
  if (extension) return !applicability.extensions.has(extension);
  // Semgrep targets extensionless scripts by their interpreter line, so one it did not scan is a failure.
  let handle;
  try {
    handle = await fs.open(path.join(root, file), "r");
    const { bytesRead, buffer } = await handle.read(Buffer.alloc(2), 0, 2, 0);
    return !(bytesRead === 2 && buffer.toString("latin1") === "#!");
  } catch { return false; }
  finally { await handle?.close(); }
}

function inheritedCertificateEnvironment(environment = process.env) {
  const result = {};
  for (const name of ["SSL_CERT_FILE", "SSL_CERT_DIR"]) {
    const value = environment?.[name];
    if (typeof value === "string" && value.length > 0 && value.length <= 4096 && !value.includes("\0")) result[name] = value;
  }
  return result;
}

/** Run Semgrep with private state and only the certificate paths it may need. */
export async function runSemgrepCommand(request, { runner = runCommand, environment = process.env } = {}) {
  const runtime = await createPrivateTempDir("security-gate-semgrep-runtime-");
  try {
    const env = {
      ...inheritedCertificateEnvironment(environment),
      SEMGREP_LOG_FILE: path.join(runtime, "semgrep.log"),
      SEMGREP_SETTINGS_FILE: path.join(runtime, "settings.yml"),
      XDG_CONFIG_HOME: path.join(runtime, "config"),
      XDG_CACHE_HOME: path.join(runtime, "cache")
    };
    // Keep the scanner's mutable state inside the private runtime directory.
    // Callers may add unrelated environment values, but cannot redirect its
    // settings, cache, or log into the workspace or the user's home directory.
    return await runner({ ...request, env: { ...(request.env ?? {}), ...env } });
  } finally {
    await removePrivateTempDir(runtime);
  }
}

function invalidResult(runId, state, requested, message, provenance = {}) {
  return createResult({
    runId,
    state,
    coverage: { requested, scanned: 0, skipped: requested, errors: 1 },
    provenance,
    errors: [{ code: "semgrep_invalid", message }],
    limitations: ["Semgrep did not produce complete validated coverage."]
  });
}

export async function scanWithSemgrep({
  runId,
  root,
  requestedPaths,
  config = DEFAULT_RULESET,
  executable = "semgrep",
  networkAllowed = false,
  extraArgs = [],
  runner = runCommand,
  signal
}) {
  if (!Array.isArray(requestedPaths)) throw new SemgrepContractError("requestedPaths must be an array.");
  const selected = new Set(requestedPaths);
  if (selected.size !== requestedPaths.length || requestedPaths.some((file) =>
    typeof file !== "string" || !file || path.isAbsolute(file) || file.includes("\0") ||
    file.split(/[\\/]/).some((part) => part === ".." || part === "." || !part))) {
    throw new SemgrepContractError("Scan targets must be unique workspace-relative file paths.");
  }
  if (extraArgs.length) throw new SemgrepContractError("extra_args is deprecated and not accepted by the safe scanner.");
  if (!requestedPaths.length) {
    return createResult({ runId, state: "not_run", coverage: { requested: 0, scanned: 0, skipped: 0 }, scope: { content_source: "none", selected_paths: [] }, provenance: { engine: "semgrep" } });
  }
  if (!networkAllowed && /^https?:/i.test(config)) throw new SemgrepContractError("Remote rules require explicit network consent.");
  const provenance = { engine: "semgrep", ruleset: await rulesetProvenance(config), network: networkAllowed ? "authorized" : "disabled" };
  const args = ["scan", "--config", config, "--json", "--quiet", "--error", "--metrics=off", "--disable-version-check", "--", ...requestedPaths];
  let execution;
  try {
    execution = await runSemgrepCommand({ command: executable, args, cwd: root, timeoutMs: 120_000, signal }, { runner });
  } catch {
    return invalidResult(runId, "failed", requestedPaths.length, "Semgrep could not be started.", provenance);
  }
  if (execution.cancelled) return invalidResult(runId, "cancelled", requestedPaths.length, "Semgrep scan was cancelled.", provenance);
  if (execution.timedOut || execution.overflowed || ![0, 1].includes(execution.exitCode)) {
    return invalidResult(runId, "failed", requestedPaths.length, "Semgrep failed before producing a valid result.", provenance);
  }
  let parsed;
  try {
    parsed = parseCommandJson(execution);
  } catch {
    return invalidResult(runId, "failed", requestedPaths.length, "Semgrep emitted malformed or empty JSON.", provenance);
  }
  if (!parsed || !Array.isArray(parsed.results) || !Array.isArray(parsed.errors)) {
    return invalidResult(runId, "failed", requestedPaths.length, "Semgrep JSON did not contain results and errors arrays.", provenance);
  }
  const errors = parsed.errors.map(() => ({ code: "semgrep_engine_error", message: "Semgrep reported an engine error; coverage may be incomplete." }));
  const problem = (message) => errors.push({ code: "semgrep_invalid", message });
  const relativeTarget = (file) => {
    if (typeof file !== "string" || !file || file.includes("\0")) return null;
    const relative = path.relative(path.resolve(root), path.resolve(root, file));
    return selected.has(relative) ? relative : null;
  };
  const scanned = new Set();
  if (!Array.isArray(parsed.paths?.scanned)) problem("Semgrep omitted file coverage evidence.");
  else for (const file of parsed.paths.scanned) {
    const relative = relativeTarget(file);
    if (!relative || scanned.has(relative)) problem("Semgrep reported invalid or duplicate file coverage.");
    else scanned.add(relative);
  }
  let applicability = null;
  try { applicability = rulesetApplicability(await fs.readFile(config, "utf8")); } catch { /* Unknown ruleset shape: nothing is "not applicable". */ }
  const inapplicable = [];
  for (const file of requestedPaths) if (!scanned.has(file) && await notApplicable(root, file, applicability)) inapplicable.push(file);
  if (scanned.size + inapplicable.length !== selected.size) problem("Semgrep did not confirm coverage for every selected file.");
  if (parsed.skipped_rules !== undefined && (!Array.isArray(parsed.skipped_rules) || parsed.skipped_rules.length)) {
    problem("Semgrep reported skipped rules or invalid rule coverage.");
  }
  const findings = [];
  for (const finding of parsed.results) {
    const relative = relativeTarget(finding?.path);
    if (!finding || !relative || !scanned.has(relative) || typeof finding.check_id !== "string" || !finding.check_id ||
      !Number.isInteger(finding.start?.line) || finding.start.line < 1 ||
      typeof finding.extra?.message !== "string" || typeof finding.extra?.severity !== "string") {
      problem("Semgrep reported an invalid or uncovered finding.");
      continue;
    }
    // The engine prefixes a rule id with the ruleset's folder path. For bundled rules that is the
    // install location on this machine, which must not end up in findings, reports or stored runs.
    const ruleId = finding.check_id.replace(/^.*\.(?=security-gate-[a-z0-9-]+$)/, "");
    findings.push({
      fingerprint: `${ruleId}:${relative}:${finding.start.line}`,
      rule_id: ruleId, path: relative, line: finding.start.line,
      message: redact(finding.extra.message), severity: finding.extra.severity, source: "semgrep"
    });
  }
  if ((execution.exitCode === 1) !== (parsed.results.length > 0)) {
    problem("Semgrep exit status disagrees with its finding evidence.");
  }
  const limitations = errors.length ? ["Semgrep did not produce complete validated coverage; findings may be incomplete."] : [];
  if (inapplicable.length) limitations.push(`${inapplicable.length} selected file(s) are in no language the bundled rules cover and were not checked.`);
  return createResult({
    runId,
    // With nothing the rules can apply to, no check took place: that is "not run", never a pass.
    state: errors.length ? "partial" : scanned.size ? "completed" : "not_run",
    coverage: { requested: selected.size, scanned: scanned.size, skipped: selected.size - scanned.size - inapplicable.length, not_applicable: inapplicable.length, errors: errors.length },
    scope: { content_source: "materialized", selected_paths: requestedPaths, not_applicable_paths: inapplicable },
    provenance,
    findings,
    errors,
    limitations
  });
}

export { DEFAULT_RULESET };
