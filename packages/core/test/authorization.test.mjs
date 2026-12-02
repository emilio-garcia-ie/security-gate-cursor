import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { consumeAuthorizationReceipt, issueAuthorizationReceipt } from "../src/authorization.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";

test("authorization receipts are interactive, policy-bound, exact-match, expiring, and single-use", async () => {
  const root = await createPrivateTempDir();
  let clock = Date.now();
  try {
    await fs.mkdir(path.join(root, "src"));
    await fs.writeFile(path.join(root, "src/a.js"), "fixture");
    await fs.writeFile(path.join(root, ".security-gate.json"), JSON.stringify({ schema_version: 1, advanced_actions: { dynamic: true, external_ai: false, lab: false } }));
    await assert.rejects(() => issueAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, operation: "shannon_pentest", isInteractive: () => false }), /interactive terminal/);
    // Shannon sends source to an AI provider, so the dynamic grant alone is not enough.
    await assert.rejects(() => issueAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, operation: "shannon_pentest", target: "http://127.0.0.1:3000", networkDestinations: ["127.0.0.1"], isInteractive: () => true, confirm: async () => true, now: () => clock }), /does not permit/);
    await fs.writeFile(path.join(root, ".security-gate.json"), JSON.stringify({ schema_version: 1, advanced_actions: { dynamic: true, external_ai: true, lab: false } }));
    const { receipt } = await issueAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, operation: "shannon_pentest", target: "http://127.0.0.1:3000", fileManifest: ["src/a.js"], networkDestinations: ["127.0.0.1"], isInteractive: () => true, confirm: async () => true, now: () => clock });
    await assert.rejects(() => consumeAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, receiptId: receipt.receipt_id, operation: "shannon_pentest", target: "http://127.0.0.1:3001", fileManifest: ["src/a.js"], networkDestinations: ["127.0.0.1"], now: () => clock }), /does not match target/);
    const consumed = await consumeAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, receiptId: receipt.receipt_id, operation: "shannon_pentest", target: "http://127.0.0.1:3000", fileManifest: ["src/a.js"], networkDestinations: ["127.0.0.1"], now: () => clock });
    assert.equal(consumed.receipt_id, receipt.receipt_id);
    await assert.rejects(() => consumeAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, receiptId: receipt.receipt_id, operation: "shannon_pentest", target: "http://127.0.0.1:3000", fileManifest: ["src/a.js"], networkDestinations: ["127.0.0.1"], now: () => clock }), /already consumed/);
    clock += 6 * 60_000;
    const second = await issueAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, operation: "shannon_pentest", target: "http://127.0.0.1:3000", fileManifest: [], networkDestinations: ["127.0.0.1"], isInteractive: () => true, confirm: async () => true, now: () => clock - 6 * 60_000 });
    await assert.rejects(() => consumeAuthorizationReceipt({ workspaceRoot: root, disposableTarget: true, receiptId: second.receipt.receipt_id, operation: "shannon_pentest", target: "http://127.0.0.1:3000", fileManifest: [], networkDestinations: ["127.0.0.1"], now: () => clock }), /expired/);
  } finally { await removePrivateTempDir(root); }
});
