import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { validateMacosApprovalRequest, verifyMacosApproval } from "../src/macos-approval.mjs";

const prefix = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
function request() {
  return { operation: "shannon_pentest", artifact_digest: "a".repeat(64), workspace: "/private/tmp/workspace", policy_digest: "b".repeat(64), toolchain_digest: "c".repeat(64), nonce: "123e4567-e89b-42d3-a456-426614174000", expires_at: "2026-09-07T12:05:00.000Z", capabilities: ["dynamic", "external_ai"], network_destinations: ["127.0.0.1", "openrouter.ai"], target: "http://127.0.0.1:3000", provider: "openrouter", model: "fixture/free", limits: { duration_seconds: 60, requests: 2 }, source_manifest: [{ path: "src/a.js", sha256: "d".repeat(64) }] };
}
function signed(payload) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ format: "der", type: "spki" });
  const point = der.subarray(prefix.length);
  return { payload: Buffer.from(JSON.stringify(payload)).toString("base64"), signature: crypto.sign("sha256", Buffer.from(JSON.stringify(payload)), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64"), public_key: point.toString("base64"), public_key_sha256: crypto.createHash("sha256").update(point).digest("hex") };
}

test("macOS approvals bind a signed helper response to the exact advanced request", () => {
  const payload = request();
  const approval = signed(payload);
  const verified = verifyMacosApproval({ approval, expected: payload, pinnedPublicKeySha256: approval.public_key_sha256, now: () => Date.parse("2026-09-07T12:00:00.000Z") });
  assert.equal(verified.request.operation, "shannon_pentest");
  assert.throws(() => verifyMacosApproval({ approval, expected: { ...payload, target: "http://127.0.0.1:4000" }, pinnedPublicKeySha256: approval.public_key_sha256, now: () => Date.parse("2026-09-07T12:00:00.000Z") }), /does not match/);
  assert.throws(() => verifyMacosApproval({ approval: { ...approval, signature: Buffer.from("tampered").toString("base64") }, expected: payload, pinnedPublicKeySha256: approval.public_key_sha256, now: () => Date.parse("2026-09-07T12:00:00.000Z") }), /did not verify/);
});

test("macOS approvals reject DER ECDSA signatures in place of the helper X9.63 form", () => {
  const payload = request();
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ format: "der", type: "spki" });
  const point = der.subarray(prefix.length);
  const approval = {
    payload: Buffer.from(JSON.stringify(payload)).toString("base64"),
    signature: crypto.sign("sha256", Buffer.from(JSON.stringify(payload)), privateKey).toString("base64"),
    public_key: point.toString("base64"),
    public_key_sha256: crypto.createHash("sha256").update(point).digest("hex")
  };
  assert.throws(() => verifyMacosApproval({ approval, expected: payload, pinnedPublicKeySha256: approval.public_key_sha256, now: () => Date.parse("2026-09-07T12:00:00.000Z") }), /did not verify/);
});

test("macOS approval binding is independent of JSON object member order", () => {
  const payload = request();
  const approval = signed(payload);
  const differentlyOrdered = {
    source_manifest: payload.source_manifest,
    limits: payload.limits,
    model: payload.model,
    provider: payload.provider,
    target: payload.target,
    network_destinations: payload.network_destinations,
    capabilities: payload.capabilities,
    expires_at: payload.expires_at,
    nonce: payload.nonce,
    toolchain_digest: payload.toolchain_digest,
    policy_digest: payload.policy_digest,
    workspace: payload.workspace,
    artifact_digest: payload.artifact_digest,
    operation: payload.operation
  };
  const verified = verifyMacosApproval({ approval, expected: differentlyOrdered, pinnedPublicKeySha256: approval.public_key_sha256, now: () => Date.parse("2026-09-07T12:00:00.000Z") });
  assert.equal(verified.request.nonce, payload.nonce);
});

test("approval requests require the complete capability set and strict bound fields", () => {
  assert.throws(() => validateMacosApprovalRequest({ ...request(), capabilities: ["dynamic"] }), /binding/);
  assert.throws(() => validateMacosApprovalRequest({ ...request(), unknown: true }), /schema/);
});
