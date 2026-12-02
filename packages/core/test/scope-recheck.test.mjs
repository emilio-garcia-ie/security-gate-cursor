import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { runCommand } from "../src/execution.mjs";
import { createResult } from "../src/results.mjs";
import { materializeStagedScope, materializeChangesScope, materializeWorkspaceScope } from "../src/scope.mjs";
import { checkWorkspace, recheckWorkspace } from "../src/workflow.mjs";

async function git(root, args) {
  const result = await runCommand({ command: "git", args: ["-C", root, ...args] });
  assert.equal(result.ok, true, result.stderr);
  return result;
}
async function fixture(use, withGit = true) {
  const root = await createPrivateTempDir();
  try {
    if (withGit) {
      await git(root, ["init"]);
      await git(root, ["config", "user.name", "Fixture"]);
      await git(root, ["config", "user.email", "fixture@example.invalid"]);
    }
    await use(root);
  } finally { await removePrivateTempDir(root); }
}
async function inspect(materializer, root, use, options) {
  const scope = await materializer(root, options);
  try { await use(scope); } finally { await scope.cleanup(); }
}
const scanner = async ({ runId, requestedPaths }) => createResult({ runId, state: "completed", coverage: { requested: requestedPaths.length, scanned: requestedPaths.length } });

test("changes consumes rename source fields without treating them as additional status records", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "?? phantom.js"), "const fixture = true;\n");
  await git(root, ["add", "--", "?? phantom.js"]); await git(root, ["commit", "-m", "fixture"]);
  await git(root, ["mv", "--", "?? phantom.js", "renamed\nfile.js"]);
  await inspect(materializeChangesScope, root, (scope) => {
    assert.deepEqual(scope.selected.map((entry) => entry.path), ["renamed\nfile.js"]);
    assert.deepEqual(scope.skipped, []);
    assert.equal(scope.selected[0].previous_path, "?? phantom.js");
  });
}));

test("staged bytes include unusual names but exclude symlink blobs and disclose deletions", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "deleted.js"), "before\n");
  await git(root, ["add", "."]); await git(root, ["commit", "-m", "fixture"]);
  await fs.unlink(path.join(root, "deleted.js"));
  await fs.symlink("missing-target.js", path.join(root, "link.js"));
  await fs.writeFile(path.join(root, "-new\nname.js"), "index bytes\n");
  await git(root, ["add", "-A"]);
  await fs.writeFile(path.join(root, "-new\nname.js"), "working bytes\n");
  await inspect(materializeStagedScope, root, async (scope) => {
    assert.deepEqual(scope.selected.map((entry) => entry.path), ["-new\nname.js"]);
    assert.equal(await fs.readFile(path.join(scope.root, "-new\nname.js"), "utf8"), "index bytes\n");
    assert.ok(scope.skipped.some((entry) => entry.path === "link.js" && entry.reason === "symlink"));
    assert.ok(scope.skipped.some((entry) => entry.path === "deleted.js" && entry.reason === "deleted"));
  });
}));

test("changes includes eligible dotfiles and accounts for deleted content", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "deleted.js"), "before\n");
  await git(root, ["add", "."]); await git(root, ["commit", "-m", "fixture"]);
  await fs.unlink(path.join(root, "deleted.js"));
  await fs.writeFile(path.join(root, ".hidden.js"), "const fixture = true;\n");
  await inspect(materializeChangesScope, root, (scope) => {
    assert.deepEqual(scope.selected.map((entry) => entry.path), [".hidden.js"]);
    assert.ok(scope.skipped.some((entry) => entry.path === "deleted.js"));
  });
}));

test("workspace obeys Git ignore behavior without ignoring tracked files", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, ".gitignore"), "ignored.js\ntracked.js\n");
  await fs.writeFile(path.join(root, "ignored.js"), "excluded\n");
  await fs.writeFile(path.join(root, "tracked.js"), "tracked\n");
  await git(root, ["add", "-f", "tracked.js"]);
  await inspect(materializeWorkspaceScope, root, (scope) => {
    assert.ok(scope.selected.some((entry) => entry.path === "tracked.js"));
    assert.ok(!scope.selected.some((entry) => entry.path === "ignored.js"));
  });
}));

test("exactly reaching a workspace file limit is not itself incomplete coverage", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "only.js"), "one\n");
  await inspect(materializeWorkspaceScope, root, (scope) => assert.deepEqual(scope.skipped, []), { maxFiles: 1 });
  await fs.writeFile(path.join(root, "second.js"), "two\n");
  await inspect(materializeWorkspaceScope, root, (scope) => {
    assert.equal(scope.selected.length, 1);
    assert.equal(scope.skipped.length, 1);
    assert.notEqual(scope.skipped[0].path, ".");
  }, { maxFiles: 1 });
}, false));

test("recheck freezes selected paths but reads their new bytes even when they are no longer changed", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "original.js"), "original\n");
  const first = await checkWorkspace({ workspaceRoot: root, scope: "changes", scanner });
  await git(root, ["add", "original.js"]); await git(root, ["commit", "-m", "original"]);
  await fs.writeFile(path.join(root, "new.js"), "must not broaden\n");
  const second = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner });
  assert.deepEqual(second.scope.selected_paths, ["original.js"]);
  assert.equal(second.recheck_of, first.run_id);
  await fs.writeFile(path.join(root, "original.js"), "updated\n");
  const third = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner });
  assert.notEqual(third.scope.selected_hashes[0].hash, first.scope.selected_hashes[0].hash);
  await fs.unlink(path.join(root, "original.js"));
  const missing = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner });
  assert.equal(missing.verdict, "unknown");
  assert.equal(missing.coverage.requested, 1);
  assert.equal(missing.coverage.skipped, 1);
}));

test("staged recheck keeps index content and ignores newly staged paths", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "original.js"), "index one\n"); await git(root, ["add", "."]);
  const first = await checkWorkspace({ workspaceRoot: root, scope: "staged", scanner });
  await fs.writeFile(path.join(root, "original.js"), "index two\n"); await git(root, ["add", "."]);
  await fs.writeFile(path.join(root, "original.js"), "unstaged three\n");
  await fs.writeFile(path.join(root, "new.js"), "new\n"); await git(root, ["add", "new.js"]);
  const second = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner });
  assert.deepEqual(second.scope.selected_paths, ["original.js"]);
  assert.equal(second.scope.content_source, "git_index");
  assert.notEqual(second.scope.selected_hashes[0].hash, first.scope.selected_hashes[0].hash);
}));

test("recheck refuses changed policy instead of silently changing its configuration", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "app.js"), "fixture\n");
  const first = await checkWorkspace({ workspaceRoot: root, scope: "changes", scanner });
  await fs.writeFile(path.join(root, ".security-gate.json"), '{"schema_version":"1"}');
  let calls = 0;
  const result = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner: async () => { calls++; throw new Error("must not execute"); } });
  assert.equal(result.state, "blocked");
  assert.equal(calls, 0);
  assert.equal(result.recheck_of, first.run_id);
}));

test("staged submodule and unmerged entries remain unscanned", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "base.js"), "base\n"); await git(root, ["add", "."]); await git(root, ["commit", "-m", "base"]);
  const commit = (await git(root, ["rev-parse", "HEAD"])).stdout.trim();
  const blob = (await git(root, ["rev-parse", "HEAD:base.js"])).stdout.trim();
  await git(root, ["update-index", "--add", "--cacheinfo", `160000,${commit},module`]);
  const conflict = await runCommand({ command: "git", args: ["-C", root, "update-index", "--index-info"],
    stdinData: `100644 ${blob} 1\tconflicted.js\n100644 ${blob} 2\tconflicted.js\n100644 ${blob} 3\tconflicted.js\n` });
  assert.equal(conflict.ok, true);
  await inspect(materializeStagedScope, root, (scope) => {
    assert.equal(scope.selected.length, 0);
    assert.ok(scope.skipped.some((entry) => entry.path === "module" && entry.reason === "submodule"));
    assert.ok(scope.skipped.some((entry) => entry.path === "conflicted.js" && entry.reason === "unmerged_index"));
  });
}));

test("all materializers enforce per-file bounds and do not follow directory symlinks", async () => fixture(async (root) => {
  const outside = await createPrivateTempDir();
  try {
    await fs.writeFile(path.join(root, "large.js"), "large fixture\n"); await git(root, ["add", "large.js"]);
    await fs.writeFile(path.join(outside, "outside.js"), "external\n");
    await fs.symlink(outside, path.join(root, "escape"));
    for (const materializer of [materializeStagedScope, materializeChangesScope, materializeWorkspaceScope]) {
      await inspect(materializer, root, (scope) => {
        assert.equal(scope.selected.length, 0);
        assert.ok(scope.skipped.some((entry) => entry.path === "large.js" && entry.reason === "size_limit"));
      }, { maxBytes: 4 });
    }
    await inspect(materializeWorkspaceScope, root, (scope) => {
      assert.equal(scope.selected.length, 0);
      assert.equal(scope.skipped[0].reason, "unsafe_path");
    }, { paths: ["escape/outside.js"] });
  } finally { await removePrivateTempDir(outside); }
}));

test("index mutation during materialization is rejected", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "app.js"), "one\n"); await git(root, ["add", "."]);
  let reads = 0;
  const runner = async (request) => {
    if (request.args.includes("ls-files") && ++reads === 2) {
      await fs.writeFile(path.join(root, "app.js"), "two\n"); await git(root, ["add", "app.js"]);
    }
    return runCommand(request);
  };
  await assert.rejects(materializeStagedScope(root, { runner }), /index changed/);
}));

test("replacement refs cannot substitute staged bytes and all Git calls deny lazy network fetches", async () => fixture(async (root) => {
  await fs.writeFile(path.join(root, "original.js"), "original index\n"); await git(root, ["add", "."]);
  const original = (await git(root, ["rev-parse", ":original.js"])).stdout.trim();
  await fs.writeFile(path.join(root, "alternate.js"), "replacement bytes\n");
  const replacement = (await git(root, ["hash-object", "-w", "alternate.js"])).stdout.trim();
  await git(root, ["replace", original, replacement]);
  const runner = async (request) => {
    assert.equal(request.env.GIT_NO_LAZY_FETCH, "1");
    assert.equal(request.env.GIT_ALLOW_PROTOCOL, "");
    assert.ok(request.args.includes("--no-replace-objects"));
    return runCommand(request);
  };
  await inspect(materializeStagedScope, root, async (scope) => {
    assert.equal(await fs.readFile(path.join(scope.root, "original.js"), "utf8"), "original index\n");
  }, { runner });
}));

test("empty recheck stays empty and legacy contracts cannot trigger a wider check", async () => fixture(async (root) => {
  let calls = 0;
  const first = await checkWorkspace({ workspaceRoot: root, scope: "changes", scanner });
  await fs.writeFile(path.join(root, "new.js"), "new\n");
  const result = await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner: async () => { calls++; throw new Error("must not scan"); } });
  assert.equal(result.state, "not_run");
  assert.equal(calls, 0);
  const file = path.join(root, ".security-gate/runs", first.run_id, "result.json");
  delete first.provenance.configuration;
  await fs.writeFile(file, JSON.stringify(first));
  assert.equal((await recheckWorkspace({ workspaceRoot: root, runId: first.run_id, scanner })).state, "blocked");
}));
