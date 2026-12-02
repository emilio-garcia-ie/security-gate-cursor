import path from "node:path";
import { fileURLToPath } from "node:url";
import { createJobManager } from "../../src/jobs.mjs";
import { writeJsonAtomically } from "../../src/storage.mjs";
const root = process.argv[2];
const manager = createJobManager();
const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath,
  args: [fileURLToPath(new URL("./job-vendor.mjs", import.meta.url)), root], timeoutMs: 10000 });
await writeJsonAtomically(path.join(root, "owner-job.json"), { run_id: job.run_id }, { workspaceRoot: root });
await manager.wait(job.run_id);
