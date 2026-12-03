import fs from "node:fs/promises";
import path from "node:path";
import { runCommand } from "@security-gate/core/execution";

/** A pre-commit hook is ours only when it carries this exact line. Anything else is left alone. */
export const HOOK_MARKER = "# security-gate:managed-pre-commit-hook";
const HOOK_NAME = "pre-commit";
const MAX_HOOK_BYTES = 100_000;

const shellQuote = (value) => `'${value.replaceAll("'", "'\\''")}'`;

/** The hook calls the installing CLI by absolute path and blocks the commit if it is gone. */
export function hookScript({ nodePath, cliEntry }) {
  for (const value of [nodePath, cliEntry]) {
    if (typeof value !== "string" || !path.isAbsolute(value) || /[\0\r\n]/.test(value)) throw new Error("The hook needs absolute paths to Node and the Security Gate CLI.");
  }
  return `#!/bin/sh
${HOOK_MARKER}
# Installed by \`security-gate hook install\`; remove with \`security-gate hook uninstall\`.
# Runs the local code check on staged files. \`git commit --no-verify\` skips it.
NODE=${shellQuote(nodePath)}
ENTRY=${shellQuote(cliEntry)}
if [ ! -x "$NODE" ]; then
  echo "Security Gate: commit blocked. Node is no longer at $NODE. Run 'security-gate hook install' again." >&2
  exit 2
fi
if [ ! -f "$ENTRY" ]; then
  echo "Security Gate: commit blocked. The Security Gate CLI is no longer at $ENTRY. Run 'security-gate hook install' again." >&2
  exit 2
fi
exec "$NODE" "$ENTRY" check --scope staged --gate >/dev/null
`;
}

async function git(root, args, runner) {
  return runner({ command: "git", args: ["-C", root, ...args], cwd: root, env: { GIT_TERMINAL_PROMPT: "0" }, maxOutputBytes: 100_000 });
}

/** Where git keeps this repository's hooks, or the reason no hook can be managed here. */
async function repository(workspaceRoot, runner) {
  const root = path.resolve(workspaceRoot);
  let top, common, configured;
  try {
    top = await git(root, ["rev-parse", "--show-toplevel"], runner);
    if (top.ok) {
      common = await git(root, ["rev-parse", "--git-common-dir"], runner);
      configured = await git(root, ["config", "--get", "core.hooksPath"], runner);
    }
  } catch { return { problem: "git_unavailable", message: "git could not be run, so no hook was changed." }; }
  if (!top.ok || !common.ok || !common.stdout.trim()) return { problem: "not_a_git_repository", message: "This workspace is not a git repository with a working tree." };
  // `git config --get` exits 1 when the key is unset; any other failure leaves the answer unknown.
  if (!configured.ok && configured.exitCode !== 1) return { problem: "git_unavailable", message: "git configuration could not be read, so no hook was changed." };
  const hooksPath = configured.ok ? configured.stdout.replace(/\r?\n$/, "") : null;
  return { hookPath: path.join(path.resolve(root, common.stdout.trim()), "hooks", HOOK_NAME), hooksPath };
}

async function existingHook(hookPath) {
  let stat;
  try { stat = await fs.lstat(hookPath); } catch (error) { if (error.code === "ENOENT") return { kind: "absent" }; throw error; }
  if (!stat.isFile() || stat.size > MAX_HOOK_BYTES) return { kind: "foreign" };
  const content = await fs.readFile(hookPath, "utf8");
  return { kind: content.split(/\r?\n/).includes(HOOK_MARKER) ? "ours" : "foreign", content };
}

const refused = (reason, message, extra = {}) => ({ state: "refused", reason, message, ...extra });
const HOOKS_PATH_MESSAGE = (value) => `core.hooksPath is set to "${value}", so git does not run hooks from .git/hooks. Nothing was changed. Add the gate to that hooks directory yourself; see docs/PRE_COMMIT_TEMPLATE.md.`;

/** @param {{ workspaceRoot: string, runner?: typeof runCommand }} options */
export async function hookStatus({ workspaceRoot, runner = runCommand }) {
  const repo = await repository(workspaceRoot, runner);
  if (repo.problem) return refused(repo.problem, repo.message);
  const hook = await existingHook(repo.hookPath);
  const state = { absent: "not_installed", ours: "installed", foreign: "foreign_hook" }[hook.kind];
  return { state, hook_path: repo.hookPath, hooks_path: repo.hooksPath,
    // With core.hooksPath set git ignores .git/hooks, so even our own hook would not run.
    active: state === "installed" && repo.hooksPath === null,
    message: { not_installed: "No pre-commit hook is installed.", installed: repo.hooksPath === null ? "The Security Gate pre-commit hook is installed." : "The Security Gate pre-commit hook file exists, but core.hooksPath is set, so git does not run it.",
      foreign_hook: "A pre-commit hook that Security Gate did not install is present. It is left untouched." }[state] };
}

/** @param {{ workspaceRoot: string, cliEntry: string, nodePath?: string, runner?: typeof runCommand }} options */
export async function installHook({ workspaceRoot, cliEntry, nodePath = process.execPath, runner = runCommand }) {
  const repo = await repository(workspaceRoot, runner);
  if (repo.problem) return refused(repo.problem, repo.message);
  if (repo.hooksPath !== null) return refused("hooks_path_set", HOOKS_PATH_MESSAGE(repo.hooksPath), { hooks_path: repo.hooksPath });
  const hook = await existingHook(repo.hookPath);
  if (hook.kind === "foreign") return refused("foreign_hook", `A pre-commit hook that Security Gate did not install already exists at ${repo.hookPath}. Nothing was changed. Add the gate to it yourself; see docs/PRE_COMMIT_TEMPLATE.md.`, { hook_path: repo.hookPath });
  const entry = path.resolve(cliEntry);
  try { if (!(await fs.stat(entry)).isFile()) throw new Error("not a file"); }
  catch { return refused("entry_point_missing", "The Security Gate CLI entry point could not be found, so no hook was installed."); }
  const script = hookScript({ nodePath, cliEntry: entry });
  if (hook.kind === "ours" && hook.content === script) {
    await fs.chmod(repo.hookPath, 0o755);
    return { state: "installed", changed: false, hook_path: repo.hookPath, message: "The Security Gate pre-commit hook was already installed." };
  }
  await fs.mkdir(path.dirname(repo.hookPath), { recursive: true });
  if (hook.kind === "absent") {
    // "wx" never replaces a hook that appeared after the check above.
    try { await fs.writeFile(repo.hookPath, script, { flag: "wx", mode: 0o755 }); }
    catch (error) {
      if (error.code === "EEXIST") return refused("foreign_hook", `A pre-commit hook appeared at ${repo.hookPath} during installation. Nothing was changed.`, { hook_path: repo.hookPath });
      throw error;
    }
  } else {
    const temporary = `${repo.hookPath}.security-gate-${process.pid}`;
    await fs.writeFile(temporary, script, { flag: "wx", mode: 0o755 });
    try { await fs.rename(temporary, repo.hookPath); } catch (error) { await fs.rm(temporary, { force: true }); throw error; }
  }
  await fs.chmod(repo.hookPath, 0o755);
  return { state: "installed", changed: true, hook_path: repo.hookPath,
    message: "Installed the Security Gate pre-commit hook. It checks staged files locally before each commit; `git commit --no-verify` skips it." };
}

/** @param {{ workspaceRoot: string, runner?: typeof runCommand }} options */
export async function uninstallHook({ workspaceRoot, runner = runCommand }) {
  const repo = await repository(workspaceRoot, runner);
  if (repo.problem) return refused(repo.problem, repo.message);
  const hook = await existingHook(repo.hookPath);
  if (hook.kind === "foreign") return refused("foreign_hook", `The pre-commit hook at ${repo.hookPath} was not installed by Security Gate. It was left untouched.`, { hook_path: repo.hookPath });
  if (hook.kind === "absent") return { state: "not_installed", changed: false, hook_path: repo.hookPath, message: "No Security Gate pre-commit hook was installed." };
  await fs.rm(repo.hookPath);
  return { state: "not_installed", changed: true, hook_path: repo.hookPath, message: "Removed the Security Gate pre-commit hook." };
}

/** True only when the check did not run because nothing selected is covered by any rule, with no error. */
function nothingToCheck(result) {
  return result.state === "not_run" && result.coverage?.scanned === 0 && result.coverage?.skipped === 0 &&
    result.coverage?.errors === 0 && Array.isArray(result.errors) && result.errors.length === 0 &&
    Array.isArray(result.findings) && result.findings.length === 0;
}

/**
 * Exit code for `check --gate`: 0 lets the commit through, 1 blocks on findings, 2 blocks because the
 * check is incomplete. Anything not positively recognised as safe is 2.
 */
export function gateExitCode(result) {
  if (!result || typeof result !== "object") return 2;
  if (result.state === "completed" && result.verdict === "findings") return 1;
  if (result.state === "completed" && result.verdict === "pass") return 0;
  return nothingToCheck(result) ? 0 : 2;
}

/** Short human-readable gate outcome for stderr. Paths, lines and rule ids only; no source text. */
export function gateSummary(result, { limit = 5 } = {}) {
  const code = gateExitCode(result);
  const findings = Array.isArray(result?.findings) ? result.findings : [];
  const facts = `state ${result?.state ?? "unknown"}, verdict ${result?.verdict ?? "unknown"}, ${findings.length} finding${findings.length === 1 ? "" : "s"}`;
  const lines = [];
  if (code === 1) lines.push(`Security Gate: blocked, findings in the checked files (${facts}).`);
  else if (code === 2) lines.push(`Security Gate: blocked, the check did not complete (${facts}).`);
  else if (result.state === "not_run") lines.push(`Security Gate: allowed, nothing selected is covered by a rule, so nothing was checked (${facts}).`);
  else lines.push(`Security Gate: allowed (${facts}). A pass is not a guarantee.`);
  for (const finding of findings.slice(0, limit)) lines.push(`  ${finding.path}:${finding.line} ${finding.rule_id}`);
  if (findings.length > limit) lines.push(`  ... and ${findings.length - limit} more`);
  if (code === 2) for (const error of (result?.errors ?? []).slice(0, 3)) if (typeof error?.message === "string") lines.push(`  ${error.message}`);
  if (code !== 0 && result?.run_id) lines.push(`  Details: security-gate report --run ${result.run_id}`);
  return `${lines.join("\n")}\n`;
}

/**
 * `git commit -a` and `git commit <path>` commit from a temporary index named in GIT_INDEX_FILE.
 * The staged check reads the repository's own index, so in that case it would check different
 * content from what is being committed. Returns the reason to block, or null when the indexes match.
 * @param {{ workspaceRoot: string, environment?: NodeJS.ProcessEnv, runner?: typeof runCommand }} options
 */
export async function gateIndexProblem({ workspaceRoot, environment = process.env, runner = runCommand }) {
  const named = environment.GIT_INDEX_FILE;
  if (!named) return null;
  const unverified = "Security Gate: blocked, could not confirm which git index this commit uses.";
  const canonical = async (file) => path.join(await fs.realpath(path.dirname(file)), path.basename(file));
  try {
    const root = path.resolve(workspaceRoot);
    const own = await git(root, ["rev-parse", "--git-path", "index"], runner);
    if (!own.ok || !own.stdout.trim()) return unverified;
    if (await canonical(path.resolve(root, named)) === await canonical(path.resolve(root, own.stdout.trim()))) return null;
  } catch { return unverified; }
  return "Security Gate: blocked, this commit uses a temporary index (for example `git commit -a` or `git commit <path>`), which the staged check cannot read. Stage with `git add`, then run `git commit` without -a or paths.";
}
