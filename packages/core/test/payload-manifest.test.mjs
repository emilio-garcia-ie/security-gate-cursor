import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { createPayloadManifest, validatePayloadManifest, verifyPayloadManifest } from "../src/payload-manifest.mjs";

async function fixture(t) {
  const root = await createPrivateTempDir("security-gate-payload-");
  t.after(() => removePrivateTempDir(root));
  await fs.mkdir(path.join(root, "bin"));
  await fs.mkdir(path.join(root, "lib"));
  await fs.writeFile(path.join(root, "bin/security-gate-semgrep"), "#!/bin/sh\nexit 0\n", { mode: 0o700 });
  await fs.writeFile(path.join(root, "lib/engine.dat"), "fixture");
  await fs.symlink("engine.dat", path.join(root, "lib/engine-link"));
  return root;
}

test("payload manifests stream-hash confined files and allow only confined relative symlinks", async (t) => {
  const root = await fixture(t);
  const manifest = await createPayloadManifest({ root });
  assert.equal(manifest.entries.length, 3);
  assert.equal(validatePayloadManifest(manifest).manifest_sha256, manifest.manifest_sha256);
  assert.equal((await verifyPayloadManifest({ root, manifest })).manifest_sha256, manifest.manifest_sha256);
  await fs.writeFile(path.join(root, "lib/engine.dat"), "tampered");
  await assert.rejects(verifyPayloadManifest({ root, manifest }), /do not match/);
});

test("payload assembly refuses escaping symlinks, special entries, and non-executable launchers", async (t) => {
  const root = await fixture(t);
  await fs.unlink(path.join(root, "lib/engine-link"));
  await fs.symlink("../../outside", path.join(root, "lib/engine-link"));
  await assert.rejects(createPayloadManifest({ root }), /escapes/);
  await fs.unlink(path.join(root, "lib/engine-link"));
  await fs.chmod(path.join(root, "bin/security-gate-semgrep"), 0o600);
  await assert.rejects(createPayloadManifest({ root }), /launcher/);
});
