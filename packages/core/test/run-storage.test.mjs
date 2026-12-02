import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { createResult } from "../src/results.mjs";
import { storeRun, readRun } from "../src/runs.mjs";

test("run storage refuses an escaping state symlink without touching its target", async () => {
  const root = await createPrivateTempDir();
  const outside = await createPrivateTempDir();
  try {
    await fs.symlink(outside, path.join(root, ".security-gate"));
    await assert.rejects(storeRun(root, createResult({ runId: "safe-id", state: "not_run" })));
    assert.deepEqual(await fs.readdir(outside), []);
  } finally { await removePrivateTempDir(root); await removePrivateTempDir(outside); }
});

test("run storage refuses traversal IDs and identity-mismatched records", async () => {
  const root = await createPrivateTempDir();
  try {
    await assert.rejects(storeRun(root, createResult({ runId: "../../escaped", state: "not_run" })));
    const file = await storeRun(root, createResult({ runId: "expected", state: "not_run" }));
    await fs.writeFile(file, JSON.stringify(createResult({ runId: "different", state: "not_run" })));
    await assert.rejects(readRun(root, "expected"));
  } finally { await removePrivateTempDir(root); }
});

test("run storage rejects linked result files and preserves immutable records", async () => {
  const root = await createPrivateTempDir();
  const outside = await createPrivateTempDir();
  try {
    const value = createResult({ runId: "original", state: "not_run" });
    const file = await storeRun(root, value);
    assert.deepEqual(await readRun(root, value.run_id), value);
    await assert.rejects(storeRun(root, { ...value, limitations: ["changed"] }));
    assert.deepEqual(await readRun(root, value.run_id), value);
    const foreign = path.join(outside, "foreign.json");
    await fs.writeFile(foreign, JSON.stringify(value));
    await fs.unlink(file);
    await fs.symlink(foreign, file);
    await assert.rejects(readRun(root, value.run_id));
  } finally { await removePrivateTempDir(root); await removePrivateTempDir(outside); }
});
