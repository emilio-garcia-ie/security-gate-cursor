import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { readConfinedFile } from "../src/storage.mjs";
import { runCommand } from "../src/execution.mjs";
test("confined readers reject FIFOs without waiting for a writer", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  const mkfifo = await runCommand({ command: "mkfifo", args: [path.join(root, "pipe")], cwd: root });
  assert.equal(mkfifo.ok, true);
  const script = `import {readConfinedFile} from ${JSON.stringify(new URL("../src/storage.mjs", import.meta.url).href)}; try { await readConfinedFile(process.argv[1], 'pipe'); process.exitCode=1; } catch { console.log('refused'); }`;
  const result = await runCommand({ command: process.execPath, args: ["--input-type=module", "-e", script, root], timeoutMs: 1500 });
  assert.equal(result.timedOut, false, "reader must reject before a blocking FIFO open");
  assert.equal(result.ok, true);
  assert.match(result.stdout, /refused/);
});
test("confined read limits are positive and bounded before allocation", async (t) => {
  const root = await createPrivateTempDir(); t.after(() => removePrivateTempDir(root));
  await fs.writeFile(path.join(root, "file"), "test");
  for (const maxBytes of [0, -1, 1.5, 16000001]) await assert.rejects(readConfinedFile(root, "file", { maxBytes }));
});
