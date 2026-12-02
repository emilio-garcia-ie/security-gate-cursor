import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { assertResult } from "./results.mjs";
import { canonicalRoot } from "./paths.mjs";
import { confinedPath, readConfinedFile, writeJsonAtomically } from "./storage.mjs";

function runPath(runId) {
  if (typeof runId !== "string" || !/^[A-Za-z0-9-]{1,128}$/.test(runId)) throw new Error("Invalid run id.");
  return `.security-gate/runs/${runId}`;
}

export function newRunId() {
  return `${new Date().toISOString().replace(/[-:.TZ]/g, "")}-${crypto.randomBytes(6).toString("hex")}`;
}

export async function storeRun(workspace, result) {
  assertResult(result);
  const relative = runPath(result.run_id);
  const root = await canonicalRoot(workspace);
  const target = await confinedPath(root, relative, { createParents: true });
  // Exclusive reservation prevents concurrent writers from replacing a run.
  // An interrupted reservation remains unreadable, never a successful record.
  await fs.mkdir(target, { mode: 0o700 });
  const file = path.join(target, "result.json");
  await writeJsonAtomically(file, result, { workspaceRoot: root, validate: assertResult });
  return file;
}

export async function readRun(workspace, runId) {
  const relative = runPath(runId);
  const root = await canonicalRoot(workspace);
  const result = JSON.parse((await readConfinedFile(root, `${relative}/result.json`, { maxBytes: 16_000_000 })).toString("utf8"));
  if (result.run_id !== runId) throw new Error("Stored run identity does not match its path.");
  return assertResult(result);
}
