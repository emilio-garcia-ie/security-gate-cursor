import test from "node:test";
import assert from "node:assert/strict";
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
test("handbrake hints may deny but never authorize any dynamic action", () => {
  for (const [name, env, detected] of cases) {
    const result = productionHandbrake(env);
    assert.equal(result.dynamic_allowed, false, name);
    assert.equal(result.reasons.length > 0, detected, name);
  }
});
test("MCP handbrake always denies dynamic work, including a fixture without production hints", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  for (const [name, env, detected] of cases) {
    await withMcpHarness({ args: [server], cwd: root, env: { PATH: "", ...env } }, async ({ callTool }) => {
      const result = JSON.parse((await callTool("handbrake_scan", { workspaceRoot: root })).content[0].text);
      assert.equal(result.dynamic_allowed, false, name);
      assert.equal(result.reasons.length > 0, detected, name);
    });
  }
});
