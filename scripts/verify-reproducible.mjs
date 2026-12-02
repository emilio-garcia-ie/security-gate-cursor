import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { runCommand } from "../packages/core/src/execution.mjs";
import { readArtifact } from "../packages/cli/src/artifact.mjs";
const root = fileURLToPath(new URL("../", import.meta.url));
let previous;
for (let attempt = 0; attempt < 2; attempt++) {
  const build = await runCommand({ command: process.execPath, args: ["scripts/build.mjs"], cwd: root, timeoutMs: 120000, maxOutputBytes: 1000000 });
  assert.equal(build.ok, true, build.stderr || build.stdout);
  const artifact = await readArtifact(fileURLToPath(new URL("../dist/cursor/", import.meta.url)));
  if (previous) assert.deepEqual(artifact.manifest, previous, "Artifact changed between same-environment builds.");
  previous = artifact.manifest;
  console.log(`Build ${attempt + 1}: ${artifact.digest}`);
}
console.log("PASS: two same-environment builds match. This is not host validation or release approval.");
