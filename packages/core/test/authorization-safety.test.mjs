import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { issueAuthorizationReceipt, consumeAuthorizationReceipt } from "../src/authorization.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";

async function fixture(use) {
  const root = await createPrivateTempDir();
  try {
    await fs.mkdir(path.join(root, ".security-gate/receipts"), { recursive: true, mode: 0o700 });
    await fs.writeFile(path.join(root, ".security-gate.json"), JSON.stringify({ schema_version: 1, advanced_actions: { dynamic: true, external_ai: true, lab: false } }));
    await fs.writeFile(path.join(root, "app.js"), "original bytes");
    const input = { workspaceRoot: root, operation: "shannon_pentest", target: "http://127.0.0.1:3000", fileManifest: ["app.js"], networkDestinations: ["127.0.0.1"], disposableTarget: true };
    const issue = () => issueAuthorizationReceipt({ ...input, isInteractive: () => true, confirm: async () => true });
    await use({ root, input, issue });
  } finally { await removePrivateTempDir(root); }
}

test("receipt issuance requires a confirmed disclosure, not just a TTY", async () => fixture(async ({ input }) => {
  await assert.rejects(() => issueAuthorizationReceipt({ ...input, isInteractive: () => true }), /confirm/i);
  await assert.rejects(() => issueAuthorizationReceipt({ ...input, isInteractive: () => true, confirm: async () => false }), /confirm/i);
}));

test("receipt expiry, version and ID tampering fail closed", async () => fixture(async ({ issue, input }) => {
  for (const changes of [{ expires_at: "garbage" }, { schema_version: 99 }, { receipt_id: "different" }, { issued_at: "garbage" }]) {
    const { receipt, receiptPath } = await issue();
    await fs.writeFile(receiptPath, JSON.stringify({ ...receipt, ...changes }));
    await assert.rejects(() => consumeAuthorizationReceipt({ ...input, receiptId: receipt.receipt_id }));
  }
}));

test("receipt paths are validated before any read or marker write", async () => fixture(async ({ input }) => {
  await assert.rejects(() => consumeAuthorizationReceipt({ ...input, receiptId: "../../../../outside" }), /id/i);
}));

test("file content and policy edits invalidate an issued receipt", async () => fixture(async ({ root, input, issue }) => {
  const first = await issue();
  await fs.writeFile(path.join(root, "app.js"), "changed bytes");
  await assert.rejects(() => consumeAuthorizationReceipt({ ...input, receiptId: first.receipt.receipt_id }), /match|changed/i);
  const second = await issue();
  await fs.writeFile(path.join(root, ".security-gate.json"), JSON.stringify({ schema_version: 1, advanced_actions: { dynamic: false } }));
  await assert.rejects(() => consumeAuthorizationReceipt({ ...input, receiptId: second.receipt.receipt_id }));
}));

test("only one concurrent receipt consumer can succeed", async () => fixture(async ({ input, issue }) => {
  const { receipt } = await issue();
  const results = await Promise.allSettled(Array.from({ length: 8 }, () => consumeAuthorizationReceipt({ ...input, receiptId: receipt.receipt_id })));
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
}));

test("remote and non-disposable dynamic targets are rejected before confirmation", async () => fixture(async ({ input }) => {
  for (const changes of [{ target: "https://example.invalid" }, { target: "http://secret@127.0.0.1" }, { disposableTarget: false }]) {
    let confirmations = 0;
    await assert.rejects(() => issueAuthorizationReceipt({ ...input, ...changes, isInteractive: () => true, confirm: async () => { confirmations++; return true; } }));
    assert.equal(confirmations, 0);
  }
}));
