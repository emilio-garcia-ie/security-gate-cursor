import assert from "node:assert/strict";
import test from "node:test";
import { validateVendorRunRequest, validateWorkerArtifact } from "../src/vendor-contract.mjs";

const digest = (letter) => letter.repeat(64);
const worker = { component: "shannon", image: `security-gate/shannon@sha256:${digest("a")}`, platform: "linux/arm64", artifact_digest: digest("b"), read_only_root: true, no_new_privileges: true, drop_all_capabilities: true };
function request() {
  return { schema_version: 1, request_id: "123e4567-e89b-42d3-a456-426614174000", operation: "shannon_pentest", artifact_digest: digest("c"), toolchain_digest: digest("d"), workspace: "/private/tmp/workspace", source_manifest: [{ path: "src/server.js", sha256: digest("e") }], capabilities: ["dynamic", "external_ai"], worker, target_gateway: "http://127.0.0.1:49152", provider_gateway: "http://127.0.0.1:49153", network_destinations: ["target-forwarder", "model-gateway"], limits: { deadline_seconds: 900, max_requests: 50, max_output_bytes: 65536 } };
}

test("vendor run intent accepts only immutable reviewed worker bindings", () => {
  assert.equal(validateVendorRunRequest(request()).operation, "shannon_pentest");
  assert.equal(validateWorkerArtifact(worker).platform, "linux/arm64");
});

test("vendor run intent rejects floating images, arbitrary execution, and wrong network/capability bindings", () => {
  assert.throws(() => validateWorkerArtifact({ ...worker, image: "security-gate/shannon:latest" }), /immutable/);
  assert.throws(() => validateVendorRunRequest({ ...request(), command: "sh" }), /schema/);
  assert.throws(() => validateVendorRunRequest({ ...request(), capabilities: ["dynamic"] }), /capabilities/);
  assert.throws(() => validateVendorRunRequest({ ...request(), network_destinations: ["model-gateway", "metadata.google.internal", "target-forwarder"] }), /network disclosure/);
  assert.throws(() => validateVendorRunRequest({ ...request(), target_gateway: "http://example.com" }), /gateway/);
  assert.throws(() => validateVendorRunRequest({ ...request(), source_manifest: [{ path: "a", sha256: digest("e") }, { path: "a", sha256: digest("f") }] }), /manifest/);
});
