import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { admittedToolchainComponent, toolchainDigest, validateToolchainLock } from "../src/toolchain.mjs";
import { validateSemgrepMacosArm64Lock } from "../src/engine-payload.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

test("captured toolchain lock has exact archive evidence but admits no executable vendor", async () => {
  const lock = validateToolchainLock(JSON.parse(await fs.readFile(path.join(root, "docs/refactor/admission/toolchain-lock.json"), "utf8")));
  assert.equal(lock.components.deepsec.version, "2.3.9");
  assert.match(lock.components.deepsec.sha512, /^[a-f0-9]{128}$/);
  assert.match(toolchainDigest(lock), /^[a-f0-9]{64}$/);
  assert.throws(() => admittedToolchainComponent(lock, "deepsec"), /not admitted/);
});

test("the macOS Semgrep input lock is complete, hash-bound, and explicitly not shippable", async () => {
  const lock = validateSemgrepMacosArm64Lock(JSON.parse(await fs.readFile(path.join(root, "engines/semgrep-macos-arm64.lock.json"), "utf8")));
  assert.equal(lock.status, "qualified_not_shippable");
  assert.equal(lock.wheelhouse.count, 66);
  assert.equal(lock.wheelhouse.wheels.filter((wheel) => wheel.file.startsWith("semgrep-")).length, 1);
  assert.throws(() => validateSemgrepMacosArm64Lock({ ...lock, wheelhouse: { ...lock.wheelhouse, wheels: lock.wheelhouse.wheels.slice(1) } }), /wheelhouse|hash/);
});

test("toolchain locks reject floating, incomplete, and unadmitted execution evidence", () => {
  const base = { schema_version: 1, captured_at: "2026-09-07", platform: "darwin-arm64", status: "admission_pending", components: {
    vendor: { package: "example", version: "1.2.3", source: "https://example.test/source", license: "MIT", tarball: "https://example.test/example.tgz", sha512: "a".repeat(128), npm_integrity: "sha512-example", admission: "admitted" }
  } };
  assert.equal(admittedToolchainComponent(base, "vendor").version, "1.2.3");
  assert.throws(() => validateToolchainLock({ ...base, components: { vendor: { ...base.components.vendor, version: "latest" } } }), /exact archive provenance/);
  assert.throws(() => validateToolchainLock({ ...base, components: { vendor: { ...base.components.vendor, tarball: "http://example.test/a" } } }), /exact archive provenance/);
  assert.throws(() => validateToolchainLock({ ...base, components: { vendor: { ...base.components.vendor, unknown: true } } }), /identity or admission/);
});
