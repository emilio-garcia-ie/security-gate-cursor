import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { productionHandbrake } from "../lib/handbrake.mjs";
import { withMcpHarness } from "./helpers/mcp-harness.mjs";
const server = fileURLToPath(new URL("../index.mjs", import.meta.url));
const cases = [
  ["no production hints", {}, false],
  ["NODE_ENV", { NODE_ENV: "production" }, true],
  ["ENV", { ENV: "prod" }, true],
  ["PRODUCTION", { PRODUCTION: "true" }, true],
  ["remote DB", { DATABASE_URL: "postgresql://fixture:fixture@db.example.invalid/app" }, true],
  ...["myappprod", "prod-db", "staging-db", "delivery-db", "mainDB", "app_prod_v2"].map((name) => [name,
    { DATABASE_URL: `postgresql://fixture:fixture@localhost/${name}` }, !["staging-db", "delivery-db"].includes(name)])
];
test("handbrake hints alone never allow dynamic work; policy plus no production signal does", () => {
  for (const [name, env, detected] of cases) {
    const result = productionHandbrake(env);
    assert.equal(result.dynamic_allowed, false, name);
    assert.equal(result.reasons.length > 0, detected, name);
    // Opting in through policy lifts the answer only where no production signal exists.
    assert.equal(productionHandbrake(env, { policyAllowsDynamic: true }).dynamic_allowed, !detected, name);
  }
});
test("MCP handbrake denies dynamic work without a project policy, including with no production hints", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  for (const [name, env, detected] of cases) {
    await withMcpHarness({ args: [server], cwd: root, env: { PATH: "", ...env } }, async ({ callTool }) => {
      const result = JSON.parse((await callTool("handbrake_scan", { workspaceRoot: root })).content[0].text);
      assert.equal(result.dynamic_allowed, false, name);
      assert.equal(result.reasons.length > 0, detected, name);
    });
  }
});
test("MCP handbrake reports a lab as not blocked only when policy opts in and no production signal exists", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  const policy = (dynamic) => fs.writeFile(path.join(root, ".security-gate.json"), JSON.stringify({ schema_version: 1, advanced_actions: { dynamic, external_ai: false, lab: false } }));
  const scan = (env) => withMcpHarness({ args: [server], cwd: root, env: { PATH: "", ...env } }, async ({ callTool }) => (await callTool("handbrake_scan", {})).structuredContent);
  await policy(true);
  assert.equal((await scan({})).dynamic_allowed, true);
  assert.equal((await scan({ NODE_ENV: "production" })).dynamic_allowed, false);
  await policy(false);
  assert.equal((await scan({})).dynamic_allowed, false);
  await fs.writeFile(path.join(root, ".security-gate.json"), "{not json");
  assert.equal((await scan({})).dynamic_allowed, false);
});
