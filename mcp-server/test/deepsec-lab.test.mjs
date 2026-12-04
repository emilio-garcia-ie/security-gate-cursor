import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateTempDir, removePrivateTempDir } from "../../packages/core/src/paths.mjs";
import { issueAuthorizationReceipt, labComposeBinding, LAB_NETWORK_DESTINATIONS } from "../../packages/core/src/authorization.mjs";
import { createJobManager } from "../../packages/core/src/jobs.mjs";
import { runCommand } from "../../packages/core/src/execution.mjs";
import { runDeepSecAction, lockfilePinsDeepsec, DEEPSEC_PIN } from "../lib/deepsec.mjs";
import { runLabAction } from "../lib/lab-bootstrap.mjs";
import { normalizeLegacyResult } from "../lib/legacy-contract.mjs";

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const lock = (version = DEEPSEC_PIN.version, integrity = DEEPSEC_PIN.integrity) => `lockfileVersion: '9.0'\n\npackages:\n\n  deepsec@${version}:\n    resolution: {integrity: ${integrity}}\n    engines: {node: '>=22'}\n\n  tar@7.5.20:\n    resolution: {integrity: sha512-other}\n`;
const policy = (grants) => JSON.stringify({ schema_version: 1, advanced_actions: { dynamic: false, external_ai: false, lab: false, ...grants } });

/** Stand-ins for pnpm and docker: they record their arguments and never reach a model, registry or daemon. */
async function fixture(t, { grants = { external_ai: true, lab: true }, lockText = lock(), exit = 0, output = "done" } = {}) {
  const root = await fs.realpath(await createPrivateTempDir()), bin = await createPrivateTempDir();
  const manager = createJobManager();
  t.after(async () => { await manager.close(); await removePrivateTempDir(root); await removePrivateTempDir(bin); });
  if (grants) await fs.writeFile(path.join(root, ".security-gate.json"), policy(grants));
  await fs.mkdir(path.join(root, "src")); await fs.writeFile(path.join(root, "src/a.js"), "a"); await fs.writeFile(path.join(root, "src/b.js"), "b");
  if (lockText !== null) { await fs.mkdir(path.join(root, ".deepsec")); await fs.writeFile(path.join(root, ".deepsec/pnpm-lock.yaml"), lockText); }
  const log = path.join(bin, "calls.log");
  for (const name of ["pnpm", "docker"]) await fs.writeFile(path.join(bin, name), `#!/bin/sh\necho "${name} $* LAB=$LAB_WORKSPACE" >> "${log}"\necho "${output}"\nexit ${exit}\n`, { mode: 0o700 });
  const calls = async () => { try { return (await fs.readFile(log, "utf8")).trim().split("\n"); } catch { return []; } };
  const commands = { pnpm: path.join(bin, "pnpm"), docker: path.join(bin, "docker") };
  const issue = (input) => issueAuthorizationReceipt({ workspaceRoot: root, isInteractive: () => true, confirm: async () => true, ...input }).then((result) => result.receipt.receipt_id);
  const review = { files: ["src/b.js", "src/a.js"], provider: "anthropic", network: ["api.anthropic.com"] };
  return { root, manager, calls, issue, review,
    deepsecReceipt: (files = review.files) => issue({ operation: "deepsec_scan", fileManifest: files, provider: "anthropic", networkDestinations: ["api.anthropic.com"] }),
    labReceipt: async () => issue({ operation: "lab_start", target: await labComposeBinding(repository), networkDestinations: [...LAB_NETWORK_DESTINATIONS] }),
    deepsec: (input) => runDeepSecAction({ workspaceRoot: root, jobManager: manager, commands, ...input }),
    lab: (input) => runLabAction({ repoRoot: repository, workspaceRoot: root, jobManager: manager, commands, ...input }) };
}

test("the DeepSec lockfile check accepts only the single pinned release and hash", () => {
  assert.equal(lockfilePinsDeepsec(lock()), true);
  assert.equal(lockfilePinsDeepsec(lock("2.3.15")), false);
  assert.equal(lockfilePinsDeepsec(lock(DEEPSEC_PIN.version, "sha512-different")), false);
  assert.equal(lockfilePinsDeepsec(lock() + `\n  deepsec@9.9.9:\n    resolution: {integrity: ${DEEPSEC_PIN.integrity}}\n`), false);
  assert.equal(lockfilePinsDeepsec("packages: {}\n"), false);
});

test("DeepSec scan is blocked without valid files, policy, a pinned scaffold or a matching receipt; nothing runs", async (t) => {
  const open = await fixture(t);
  for (const files of [undefined, [], ["../x"], ["a,b"], ["--root"], [".deepsec/x"], ["src/a.js", "src/a.js"], Array.from({ length: 51 }, (_, index) => `f${index}`)]) {
    assert.equal((await open.deepsec({ action: "scan", ...open.review, files, receiptId: "123e4567-e89b-42d3-a456-426614174000" })).state, "blocked", JSON.stringify(files));
  }
  assert.equal((await open.deepsec({ action: "scan", ...open.review })).state, "blocked");
  assert.equal((await open.deepsec({ action: "scan", ...open.review, provider: undefined })).state, "blocked");
  assert.equal((await open.deepsec({ action: "init" })).state, "blocked");
  // A receipt for a different file set, or for bytes that changed afterwards, does not authorize this review.
  assert.equal((await open.deepsec({ action: "scan", ...open.review, receiptId: await open.deepsecReceipt(["src/a.js"]) })).state, "blocked");
  const stale = await open.deepsecReceipt();
  await fs.writeFile(path.join(open.root, "src/a.js"), "edited after approval");
  assert.equal((await open.deepsec({ action: "scan", ...open.review, receiptId: stale })).state, "blocked");
  assert.deepEqual(await open.calls(), []);
  for (const options of [{ grants: null }, { grants: { external_ai: false, dynamic: true } }, { lockText: null }, { lockText: lock("2.3.15") }]) {
    const closed = await fixture(t, options);
    for (const action of ["scan", "export"]) {
      const result = await closed.deepsec({ action, ...closed.review, receiptId: "123e4567-e89b-42d3-a456-426614174000" });
      assert.equal(result.state, "blocked", JSON.stringify(options)); normalizeLegacyResult("deepsec_review", result);
    }
    assert.equal((await closed.deepsec({ action: "scan", ...closed.review, dryRun: true })).state, "blocked");
    assert.deepEqual(await closed.calls(), []);
  }
});

test("an authorized DeepSec review runs exactly the receipt's files as one long job and never reports a verdict", async (t) => {
  const lab = await fixture(t, { exit: 1 });
  const receiptId = await lab.deepsecReceipt();
  const plan = await lab.deepsec({ action: "scan", ...lab.review, receiptId, dryRun: true });
  assert.deepEqual(plan.planned_command, ["pnpm", "--dir", "./.deepsec", "exec", "deepsec", "process", "--files", "src/a.js,src/b.js"]);
  assert.deepEqual(await lab.calls(), []);
  const started = await lab.deepsec({ action: "scan", ...lab.review, receiptId, maxMinutes: 90 });
  const shaped = normalizeLegacyResult("deepsec_review", started);
  assert.equal(shaped.state, "completed"); assert.equal(shaped.verdict, "unknown"); assert.ok(!JSON.stringify(shaped).includes(lab.root));
  const finished = await lab.manager.wait(started.job.run_id);
  assert.equal(finished.operation, "deepsec_scan"); assert.equal(finished.exit_code, 1);
  assert.deepEqual(await lab.calls(), [`pnpm --dir ${path.join(lab.root, ".deepsec")} exec deepsec process --files src/a.js,src/b.js LAB=`]);
  const status = normalizeLegacyResult("deepsec_review", await lab.deepsec({ action: "status", runId: started.job.run_id }));
  assert.match(status.job.note, /at least one new finding/); assert.equal(status.verdict, "unknown");
  assert.equal((await lab.deepsec({ action: "scan", ...lab.review, receiptId })).state, "blocked");
  assert.equal((await lab.calls()).length, 1);
});

test("a DeepSec exit 1 caused by a failed review batch is reported as an incomplete review, not as findings", async (t) => {
  const lab = await fixture(t, { exit: 1, output: "Processing complete: 0 analyses, 0 findings, 1 batch(es) failed\\n  Errored batches: 1" });
  const started = await lab.deepsec({ action: "scan", ...lab.review, receiptId: await lab.deepsecReceipt() });
  await lab.manager.wait(started.job.run_id);
  const status = normalizeLegacyResult("deepsec_review", await lab.deepsec({ action: "status", runId: started.job.run_id }));
  assert.match(status.job.note, /did not complete the review/); assert.doesNotMatch(status.job.note, /new finding/); assert.equal(status.verdict, "unknown");
});

test("DeepSec export renders locally without a receipt but still needs policy and the pinned scaffold", async (t) => {
  const lab = await fixture(t);
  const exported = normalizeLegacyResult("deepsec_review", await lab.deepsec({ action: "export" }));
  assert.equal(exported.exported, true);
  assert.deepEqual(await lab.calls(), [`pnpm --dir ${path.join(lab.root, ".deepsec")} exec deepsec export --format md-dir --out ./findings LAB=`]);
});

test("lab start is blocked without policy or a receipt bound to the current Compose definition; nothing runs", async (t) => {
  const open = await fixture(t);
  assert.equal((await open.lab({ action: "start" })).state, "blocked");
  assert.equal((await open.lab({ action: "status", autoStartIfReady: true })).state, "blocked");
  assert.equal((await open.lab({ action: "start", receiptId: "123e4567-e89b-42d3-a456-426614174000" })).state, "blocked");
  // A receipt for some other Compose definition does not authorize this one.
  const other = await open.issue({ operation: "lab_start", target: "lab-compose-sha256:" + "a".repeat(64), networkDestinations: [...LAB_NETWORK_DESTINATIONS] });
  assert.equal((await open.lab({ action: "start", receiptId: other })).state, "blocked");
  await assert.rejects(() => open.issue({ operation: "lab_start", target: "lab-compose-sha256:" + "a".repeat(64), networkDestinations: ["example.com"] }), /exact image and package sources/);
  await assert.rejects(() => open.issue({ operation: "lab_stop" }), /needs no receipt/);
  assert.deepEqual(await open.calls(), []);
  const closed = await fixture(t, { grants: { external_ai: true, lab: false } });
  for (const input of [{ action: "start", receiptId: "123e4567-e89b-42d3-a456-426614174000" }, { action: "start", dryRun: true }, { action: "stop" }]) {
    const result = await closed.lab(input);
    assert.equal(result.state, "blocked"); assert.match(result.blocked_reason, /policy/i); normalizeLegacyResult("lab_bootstrap", result);
  }
  await assert.rejects(() => closed.labReceipt(), /does not permit/);
  assert.deepEqual(await closed.calls(), []);
});

test("an authorized lab start runs the profiled Compose file with the workspace as its only mount, and stop needs no receipt", async (t) => {
  const lab = await fixture(t);
  const receiptId = await lab.labReceipt();
  const plan = normalizeLegacyResult("lab_bootstrap", await lab.lab({ action: "start", dryRun: true }));
  assert.deepEqual(plan.planned_command.slice(-5), ["--profile", "unsupported-experimental", "up", "-d", "--build"]);
  assert.match(plan.compose_binding, /^lab-compose-sha256:[a-f0-9]{64}$/);
  assert.deepEqual(await lab.calls(), []);
  const started = await lab.lab({ action: "start", receiptId });
  normalizeLegacyResult("lab_bootstrap", started);
  const finished = await lab.manager.wait(started.job.run_id);
  assert.equal(finished.state, "completed"); assert.equal(finished.operation, "lab_start");
  const compose = path.join(repository, "docker-compose.lab.yml");
  assert.deepEqual(await lab.calls(), [`docker compose -f ${compose} --profile unsupported-experimental up -d --build LAB=${lab.root}`]);
  assert.equal(normalizeLegacyResult("lab_bootstrap", await lab.lab({ action: "status", runId: started.job.run_id })).job.state, "completed");
  assert.equal((await lab.lab({ action: "start", receiptId })).state, "blocked");
  assert.equal((await lab.lab({ action: "stop" })).stopped, true);
  assert.equal((await lab.calls())[1], `docker compose -f ${compose} --profile unsupported-experimental down LAB=${lab.root}`);
});

test("only managed jobs that opt in may exceed the five-minute ceiling, up to two hours", async (t) => {
  await assert.rejects(() => runCommand({ command: process.execPath, args: ["-e", ""], timeoutMs: 300_001 }), /Timeout must be/);
  await assert.rejects(() => runCommand({ command: process.execPath, args: ["-e", ""], timeoutMs: 7_300_000, allowLongRunning: true }), /Timeout must be/);
  assert.equal((await runCommand({ command: process.execPath, args: ["-e", ""], timeoutMs: 3_600_000, allowLongRunning: true })).ok, true);
  const root = await createPrivateTempDir(); const manager = createJobManager();
  t.after(async () => { await manager.close(); await removePrivateTempDir(root); });
  const request = { workspaceRoot: root, operation: "fixture", command: process.execPath, args: ["-e", ""] };
  await assert.rejects(() => manager.start({ ...request, timeoutMs: 290_001 }), /Invalid bounded job/);
  await assert.rejects(() => manager.start({ ...request, timeoutMs: 7_200_001, longRunning: true }), /Invalid bounded job/);
  const job = await manager.start({ ...request, timeoutMs: 7_200_000, longRunning: true });
  assert.equal((await manager.wait(job.run_id)).state, "completed");
});
