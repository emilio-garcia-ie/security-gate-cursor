import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { loadWorkspaceAuthority, resolveAuthorizedWorkspace, WorkspaceAuthorityError } from "../lib/workspace-authority.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";

const server = fileURLToPath(new URL("../index.mjs", import.meta.url));
async function workspace(t) {
  const root = await createPrivateTempDir("security-gate-workspace-authority-");
  t.after(() => removePrivateTempDir(root));
  return root;
}

test("workspace authority accepts only a configured canonical host root", async (t) => {
  const root = await workspace(t);
  const outside = await workspace(t);
  const alias = path.join(path.dirname(root), `${path.basename(root)}-alias`);
  await fs.symlink(root, alias);
  t.after(() => fs.unlink(alias).catch(() => {}));

  const authority = await loadWorkspaceAuthority({ SECURITY_GATE_WORKSPACE: root });
  assert.equal(authority.root, await fs.realpath(root));
  assert.equal(await resolveAuthorizedWorkspace(authority, {}), authority.root);
  assert.equal(await resolveAuthorizedWorkspace(authority, { workspaceRoot: alias }), authority.root);
  await assert.rejects(resolveAuthorizedWorkspace(authority, { workspaceRoot: outside }), WorkspaceAuthorityError);
  await assert.rejects(resolveAuthorizedWorkspace(authority, { workspaceRoot: "." }), WorkspaceAuthorityError);
});

test("missing or malformed host authority never falls back to the server working directory", async () => {
  for (const environment of [{}, { SECURITY_GATE_WORKSPACE: "relative" }, { SECURITY_GATE_WORKSPACE: " /tmp" }]) {
    const authority = await loadWorkspaceAuthority(environment);
    assert.equal(authority.root, null);
    await assert.rejects(resolveAuthorizedWorkspace(authority, { workspaceRoot: process.cwd() }), WorkspaceAuthorityError);
  }
});

test("an unexpanded Cursor variable falls back to the folder Cursor itself reports, never to the working directory", async (t) => {
  const root = await workspace(t);
  const other = await workspace(t);
  const real = await fs.realpath(root);
  assert.equal((await loadWorkspaceAuthority({ SECURITY_GATE_WORKSPACE: "${workspaceFolder}", WORKSPACE_FOLDER_PATHS: root })).root, real);
  assert.equal((await loadWorkspaceAuthority({ WORKSPACE_FOLDER_PATHS: root })).root, real);
  // An expanded value always wins over Cursor's own variable.
  assert.equal((await loadWorkspaceAuthority({ SECURITY_GATE_WORKSPACE: root, WORKSPACE_FOLDER_PATHS: other })).root, real);
  for (const environment of [{ SECURITY_GATE_WORKSPACE: "${workspaceFolder}" }, { SECURITY_GATE_WORKSPACE: "${workspaceFolder}", WORKSPACE_FOLDER_PATHS: "relative" },
    { WORKSPACE_FOLDER_PATHS: `${root},${other}` }, { WORKSPACE_FOLDER_PATHS: `${root}${path.delimiter}${other}` }]) {
    assert.equal((await loadWorkspaceAuthority(environment)).root, null, JSON.stringify(environment));
  }
});

test("MCP tools reject a caller-selected outside workspace while accepting the host root alias", async (t) => {
  const root = await workspace(t);
  const outside = await workspace(t);
  const alias = path.join(path.dirname(root), `${path.basename(root)}-alias`);
  await fs.symlink(root, alias);
  t.after(() => fs.unlink(alias).catch(() => {}));
  await fs.writeFile(path.join(root, "package.json"), '{"dependencies":{"next":"15.0.0"}}');
  await fs.writeFile(path.join(outside, "package.json"), '{"dependencies":{"secret-package":"1.0.0"}}');

  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "", SECURITY_GATE_WORKSPACE: root } }, async ({ callTool }) => {
    const accepted = await callTool("project_profile", { workspaceRoot: alias });
    assert.equal(accepted.isError, false);
    assert.deepEqual(accepted.structuredContent.languages, ["javascript"]);

    const denied = await callTool("project_profile", { workspaceRoot: outside });
    assert.equal(denied.isError, true);
    assert.equal(denied.structuredContent.state, "failed");
    assert.equal(denied.structuredContent.verdict, "unknown");
    assert.doesNotMatch(JSON.stringify(denied), new RegExp(outside.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  });
  assert.equal(await fs.readFile(path.join(outside, "package.json"), "utf8"), '{"dependencies":{"secret-package":"1.0.0"}}');
});

test("MCP keeps status available but fails workspace operations when the host omitted authority", async (t) => {
  const root = await workspace(t);
  await withMcpHarness({ args: [server], cwd: root, env: { PATH: "", SECURITY_GATE_WORKSPACE: "" } }, async ({ callTool }) => {
    const status = await callTool("security_gate_status");
    assert.equal(status.isError, undefined);
    const check = await callTool("security_gate_check", { workspaceRoot: root, scope: "workspace" });
    assert.equal(check.isError, true);
    assert.equal(check.structuredContent.state, "failed");
    assert.equal(check.structuredContent.verdict, "unknown");
  });
});
