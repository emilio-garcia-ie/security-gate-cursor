// Controlled process-tree fixture; never a production adapter.
import { spawn } from "node:child_process";
import path from "node:path";
import { writeJsonAtomically } from "../../src/storage.mjs";
process.on("SIGTERM", () => {});
const child = spawn(process.execPath, ["-e", "process.on('SIGTERM',()=>{});setInterval(()=>{},1000)"], { stdio: "ignore", detached: false });
await writeJsonAtomically(path.join(process.argv[2], "vendor-pids.json"), { vendor: process.pid, descendant: child.pid }, { workspaceRoot: process.argv[2] });
setInterval(() => {}, 1000);
