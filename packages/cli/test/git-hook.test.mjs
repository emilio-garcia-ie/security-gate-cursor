import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../core/src/paths.mjs";
import { createResult } from "../../core/src/results.mjs";
import { runCommand } from "../../core/src/execution.mjs";
import { checkWorkspace } from "../../core/src/workflow.mjs";
import { scanWithSemgrep } from "../../core/src/semgrep.mjs";
import { combinedExitCode } from "../../core/src/dependency-audit.mjs";
import { HOOK_MARKER, installHook, uninstallHook, hookStatus, gateExitCode, gateSummary, gateIndexProblem } from "../src/git-hook.mjs";

const cli = fileURLToPath(new URL("../bin/security-gate.mjs", import.meta.url));
// Keep the developer's own git configuration (global hooks path, signing, templates) out of the fixtures.
const isolated = { GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" };
const runner = (request) => runCommand({ ...request, env: { ...(request.env ?? {}), ...isolated } });
const git = async (root, ...args) => {
  const result = await runner({ command: "git", args: ["-C", root, ...args], cwd: root });
  assert.equal(result.ok, true, result.stderr);
  return result;
};
async function repository(t) {
  const root = await fs.realpath(await createPrivateTempDir());
  t.after(() => removePrivateTempDir(root));
  await git(root, "init", "--quiet");
  await git(root, "config", "user.name", "Fixture");
  await git(root, "config", "user.email", "fixture@example.invalid");
  await git(root, "config", "commit.gpgsign", "false");
  return root;
}
const hookFile = (root) => path.join(root, ".git/hooks/pre-commit");
const exists = (file) => fs.lstat(file).then(() => true, () => false);

test("hook install writes an executable marked hook, is idempotent, and uninstall removes it", async (t) => {
  const root = await repository(t);
  assert.equal((await hookStatus({ workspaceRoot: root, runner })).state, "not_installed");
  const installed = await installHook({ workspaceRoot: root, cliEntry: cli, runner });
  assert.equal(installed.state, "installed");
  assert.equal(installed.changed, true);
  const script = await fs.readFile(hookFile(root), "utf8");
  assert.ok(script.split("\n").includes(HOOK_MARKER));
  assert.ok(script.includes(`NODE='${process.execPath}'`));
  assert.ok(script.includes(`ENTRY='${cli}'`));
  assert.match(script, /check --scope staged --gate/);
  if (process.platform !== "win32") assert.equal((await fs.stat(hookFile(root))).mode & 0o111, 0o111);
  const again = await installHook({ workspaceRoot: root, cliEntry: cli, runner });
  assert.equal(again.state, "installed");
  assert.equal(again.changed, false);
  assert.equal(await fs.readFile(hookFile(root), "utf8"), script);
  const status = await hookStatus({ workspaceRoot: root, runner });
  assert.equal(status.state, "installed");
  assert.equal(status.active, true);
  // A hook of ours pointing at an older entry point is replaced, not refused.
  await fs.writeFile(hookFile(root), `#!/bin/sh\n${HOOK_MARKER}\nexit 0\n`, { mode: 0o755 });
  assert.equal((await installHook({ workspaceRoot: root, cliEntry: cli, runner })).changed, true);
  assert.equal(await fs.readFile(hookFile(root), "utf8"), script);
  const removed = await uninstallHook({ workspaceRoot: root, runner });
  assert.equal(removed.state, "not_installed");
  assert.equal(removed.changed, true);
  assert.equal(await exists(hookFile(root)), false);
  assert.equal((await uninstallHook({ workspaceRoot: root, runner })).changed, false);
});

test("a hook Security Gate did not install is never overwritten or removed", async (t) => {
  const root = await repository(t);
  const foreign = "#!/bin/sh\necho mine\n";
  await fs.mkdir(path.dirname(hookFile(root)), { recursive: true });
  await fs.writeFile(hookFile(root), foreign, { mode: 0o755 });
  const install = await installHook({ workspaceRoot: root, cliEntry: cli, runner });
  assert.equal(install.state, "refused");
  assert.equal(install.reason, "foreign_hook");
  const uninstall = await uninstallHook({ workspaceRoot: root, runner });
  assert.equal(uninstall.state, "refused");
  assert.equal(uninstall.reason, "foreign_hook");
  assert.equal((await hookStatus({ workspaceRoot: root, runner })).state, "foreign_hook");
  assert.equal(await fs.readFile(hookFile(root), "utf8"), foreign);
});

test("install refuses when core.hooksPath is set and outside a git repository, changing nothing", async (t) => {
  const root = await repository(t);
  await git(root, "config", "core.hooksPath", "git-hooks");
  const refused = await installHook({ workspaceRoot: root, cliEntry: cli, runner });
  assert.equal(refused.state, "refused");
  assert.equal(refused.reason, "hooks_path_set");
  assert.match(refused.message, /core\.hooksPath/);
  assert.equal(await exists(hookFile(root)), false);
  assert.equal(await exists(path.join(root, "git-hooks")), false);

  const plain = await fs.realpath(await createPrivateTempDir());
  t.after(() => removePrivateTempDir(plain));
  for (const action of [installHook, uninstallHook, hookStatus]) {
    const result = await action({ workspaceRoot: plain, cliEntry: cli, runner });
    assert.equal(result.state, "refused");
    assert.equal(result.reason, "not_a_git_repository");
  }
  assert.deepEqual(await fs.readdir(plain), []);
});

test("install refuses a missing CLI entry point", async (t) => {
  const root = await repository(t);
  const result = await installHook({ workspaceRoot: root, cliEntry: path.join(root, "absent.mjs"), runner });
  assert.equal(result.reason, "entry_point_missing");
  assert.equal(await exists(hookFile(root)), false);
});

test("the installed hook gates a real git commit and fails closed when its entry point is gone", { skip: process.platform === "win32" ? "POSIX fixture" : false }, async (t) => {
  const root = await repository(t);
  const tools = await fs.realpath(await createPrivateTempDir());
  t.after(() => removePrivateTempDir(tools));
  // Stand-in for the CLI: records its arguments and exits with the code in a neighbouring file.
  const entry = path.join(tools, "it's a cli.mjs"), record = path.join(tools, "args.json"), code = path.join(tools, "code");
  await fs.writeFile(entry, `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(record)}, JSON.stringify({ args: process.argv.slice(2), cwd: process.cwd() }));\nconsole.log("stdout noise");\nprocess.exit(Number(fs.readFileSync(${JSON.stringify(code)}, "utf8")));\n`);
  assert.equal((await installHook({ workspaceRoot: root, cliEntry: entry, runner })).state, "installed");
  const commit = (...args) => runner({ command: "git", args: ["-C", root, "commit", "--quiet", "--allow-empty", "-m", "fixture", ...args], cwd: root });
  const commits = async () => (await runner({ command: "git", args: ["-C", root, "rev-list", "--count", "--all"], cwd: root })).stdout.trim();

  await fs.writeFile(code, "0");
  const allowed = await commit();
  assert.equal(allowed.ok, true, allowed.stderr);
  assert.deepEqual(JSON.parse(await fs.readFile(record, "utf8")), { args: ["check", "--scope", "staged", "--gate"], cwd: root });
  assert.doesNotMatch(allowed.stdout, /stdout noise/);
  assert.equal(await commits(), "1");

  for (const blocking of ["1", "2"]) {
    await fs.writeFile(code, blocking);
    assert.equal((await commit()).ok, false);
    assert.equal(await commits(), "1");
  }

  await fs.rm(entry);
  const missing = await commit();
  assert.equal(missing.ok, false);
  assert.match(missing.stderr, /Security Gate: commit blocked\. The Security Gate CLI is no longer at/);
  assert.equal(await commits(), "1");

  // Documented limit: --no-verify skips the hook, so it is a guard and not enforcement.
  assert.equal((await commit("--no-verify")).ok, true);
  assert.equal(await commits(), "2");
});

const finding = { fingerprint: "fixture.rule:app.js:3", rule_id: "fixture.rule", path: "app.js", line: 3, message: "Fixture finding", severity: "WARNING", source: "semgrep" };
const semgrepOutput = (scanned, results = []) => async () => ({ exitCode: results.length ? 1 : 0, stdout: JSON.stringify({ results, errors: [], paths: { scanned } }), stderr: "" });
async function staged(t, files) {
  const root = await repository(t);
  for (const [file, text] of Object.entries(files)) await fs.writeFile(path.join(root, file), text);
  if (Object.keys(files).length) await git(root, "add", "--", ...Object.keys(files));
  return root;
}
const gate = (root, scanner) => checkWorkspace({ workspaceRoot: root, scope: "staged", scanner });
// A JavaScript-only ruleset, so these cases do not depend on which languages the bundled rules cover.
async function javascriptRules(t) {
  const directory = await createPrivateTempDir();
  t.after(() => removePrivateTempDir(directory));
  const config = path.join(directory, "rules.yml");
  await fs.writeFile(config, "rules:\n  - id: fixture.rule\n    languages: [javascript]\n    severity: WARNING\n    message: Fixture finding\n    pattern: eval(...)\n");
  return config;
}

test("gate: findings block with exit 1 and are listed as path:line rule", async (t) => {
  const root = await staged(t, { "app.js": "eval(input);\n" });
  const result = await gate(root, (options) => scanWithSemgrep({ ...options,
    runner: semgrepOutput(["app.js"], [{ check_id: "fixture.rule", path: "app.js", start: { line: 1 }, extra: { message: "Fixture finding", severity: "WARNING" } }]) }));
  assert.equal(result.verdict, "findings");
  assert.equal(gateExitCode(result), 1);
  const summary = gateSummary(result);
  assert.match(summary, /blocked/);
  assert.match(summary, /state completed, verdict findings, 1 finding\)/);
  assert.match(summary, /^ {2}app\.js:1 fixture\.rule$/m);
});

test("gate: a clean completed check is allowed", async (t) => {
  const root = await staged(t, { "app.js": "const safe = true;\n", "README.md": "# Notes\n" });
  const config = await javascriptRules(t);
  const result = await gate(root, (options) => scanWithSemgrep({ ...options, config, runner: semgrepOutput(["app.js"]) }));
  assert.equal(result.state, "completed");
  assert.equal(result.verdict, "pass");
  assert.equal(gateExitCode(result), 0);
  assert.match(gateSummary(result), /allowed \(state completed, verdict pass, 0 findings\)/);
});

test("gate: a commit with nothing any rule covers is allowed although the check did not run", async (t) => {
  const root = await staged(t, { "README.md": "# Notes\n", "notes.txt": "text\n" });
  const config = await javascriptRules(t);
  const result = await gate(root, (options) => scanWithSemgrep({ ...options, config, runner: semgrepOutput([]) }));
  assert.equal(result.state, "not_run");
  assert.equal(result.verdict, "unknown");
  assert.equal(result.coverage.scanned, 0);
  assert.equal(gateExitCode(result), 0);
  assert.match(gateSummary(result), /allowed, nothing selected is covered by a rule/);
  // The existing exit code for the same result is unchanged.
  assert.equal(combinedExitCode(result), 2);
});

test("gate: a missing Semgrep engine blocks with exit 2", async (t) => {
  const root = await staged(t, { "app.js": "const safe = true;\n" });
  const result = await gate(root, (options) => scanWithSemgrep({ ...options, executable: path.join(root, "no-such-semgrep") }));
  assert.equal(result.state, "failed");
  assert.equal(gateExitCode(result), 2);
  const summary = gateSummary(result);
  assert.match(summary, /blocked, the check did not complete \(state failed, verdict unknown, 0 findings\)/);
  assert.match(summary, /Semgrep could not be started/);
});

test("gate: partial, failed, blocked and cancelled results block with exit 2, and so does anything unrecognised", async (t) => {
  const root = await staged(t, { "app.js": "const safe = true;\n", "other.js": "const also = true;\n" });
  // Semgrep confirmed only one of two code files: partial, even though it also reported a finding.
  const partial = await gate(root, (options) => scanWithSemgrep({ ...options,
    runner: semgrepOutput(["app.js"], [{ check_id: "fixture.rule", path: "app.js", start: { line: 1 }, extra: { message: "Fixture finding", severity: "WARNING" } }]) }));
  assert.equal(partial.state, "partial");
  assert.equal(gateExitCode(partial), 2);
  for (const state of ["partial", "failed", "blocked", "cancelled"]) {
    const result = createResult({ runId: `gate-${state}`, state, coverage: { requested: 1, skipped: 1, errors: 1 }, errors: [{ code: "fixture", message: "Fixture failure." }] });
    assert.equal(gateExitCode(result), 2, state);
    assert.equal(gateExitCode({ ...result, findings: [finding] }), 2, state);
  }
  // not_run is allowed only with nothing scanned, nothing skipped and no errors.
  assert.equal(gateExitCode(createResult({ runId: "gate-empty", state: "not_run" })), 0);
  assert.equal(gateExitCode(createResult({ runId: "gate-skipped", state: "not_run", coverage: { requested: 1, skipped: 1 } })), 2);
  assert.equal(gateExitCode(createResult({ runId: "gate-errors", state: "not_run", errors: [{ code: "fixture", message: "Fixture failure." }] })), 2);
  for (const invalid of [undefined, null, {}, { state: "completed" }, { state: "not_run" }, { state: "surprise", verdict: "pass" }]) assert.equal(gateExitCode(invalid), 2);
});

test("gate summary lists only the first few findings", () => {
  const findings = Array.from({ length: 8 }, (_, index) => ({ ...finding, line: index + 1, fingerprint: `fixture.rule:app.js:${index + 1}` }));
  const summary = gateSummary(createResult({ runId: "gate-many", state: "completed", findings, coverage: { requested: 1, scanned: 1 } }));
  assert.equal(summary.match(/fixture\.rule$/gm).length, 5);
  assert.match(summary, /\.\.\. and 3 more/);
  assert.match(summary, /security-gate report --run gate-many/);
  assert.doesNotMatch(summary, /Fixture finding/);
});

test("gate blocks a commit made from a temporary index", async (t) => {
  const root = await repository(t);
  assert.equal(await gateIndexProblem({ workspaceRoot: root, environment: {}, runner }), null);
  assert.equal(await gateIndexProblem({ workspaceRoot: root, environment: { GIT_INDEX_FILE: ".git/index" }, runner }), null);
  assert.equal(await gateIndexProblem({ workspaceRoot: root, environment: { GIT_INDEX_FILE: path.join(root, ".git/index") }, runner }), null);
  assert.match(await gateIndexProblem({ workspaceRoot: root, environment: { GIT_INDEX_FILE: path.join(root, ".git/index.lock") }, runner }), /temporary index/);
  assert.match(await gateIndexProblem({ workspaceRoot: root, environment: { GIT_INDEX_FILE: path.join(root, "gone/index") }, runner }), /could not confirm/);
});

test("CLI: check --gate and hook commands", async (t) => {
  const root = await repository(t);
  const run = (args, env = {}) => runCommand({ command: process.execPath, args: [cli, ...args, "--workspace", root], cwd: root, env: { ...isolated, ...env } });

  // Nothing staged: not run, nothing skipped, no errors. Allowed by the gate, exit 2 without it.
  const allowed = await run(["check", "--scope", "staged", "--gate"]);
  assert.equal(allowed.exitCode, 0, allowed.stderr);
  assert.equal(JSON.parse(allowed.stdout).state, "not_run");
  assert.match(allowed.stderr, /^Security Gate: allowed, nothing selected is covered by a rule/);
  assert.equal((await run(["check", "--scope", "staged"])).exitCode, 2);

  const temporaryIndex = await run(["check", "--scope", "staged", "--gate"], { GIT_INDEX_FILE: path.join(root, ".git/index.lock") });
  assert.equal(temporaryIndex.exitCode, 2);
  assert.match(temporaryIndex.stderr, /temporary index/);
  assert.equal(JSON.parse(temporaryIndex.stdout).state, "blocked");

  const withDependencies = await run(["check", "--scope", "staged", "--gate", "--dependencies"]);
  assert.equal(withDependencies.exitCode, 2);
  assert.match(withDependencies.stderr, /--gate runs the local code check only/);
  const wrongCommand = await run(["recheck", "--run", "x", "--gate"]);
  assert.equal(wrongCommand.exitCode, 2);
  assert.match(wrongCommand.stderr, /--gate is not valid for recheck/);

  assert.equal(JSON.parse((await run(["hook", "status", "--json"])).stdout).state, "not_installed");
  const install = await run(["hook", "install"]);
  assert.equal(install.exitCode, 0, install.stderr);
  assert.match(install.stdout, /--no-verify/);
  assert.ok((await fs.readFile(hookFile(root), "utf8")).includes(`ENTRY='${cli}'`));
  assert.equal(JSON.parse((await run(["hook", "status", "--json"])).stdout).state, "installed");
  assert.equal((await run(["hook", "uninstall"])).exitCode, 0);
  assert.equal(await exists(hookFile(root)), false);

  await fs.mkdir(path.dirname(hookFile(root)), { recursive: true });
  await fs.writeFile(hookFile(root), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const refused = await run(["hook", "install"]);
  assert.equal(refused.exitCode, 2);
  assert.match(refused.stderr, /did not install already exists/);
  assert.equal((await run(["hook"])).exitCode, 2);
  assert.equal((await run(["hook", "reinstall"])).exitCode, 2);
});
