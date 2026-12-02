import { readdir } from "node:fs/promises";
import { runCommand } from "../packages/core/src/execution.mjs";
import path from "node:path";

async function filesUnder(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const nested = await Promise.all(entries.map(async (entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory() && !["node_modules", ".git"].includes(entry.name)) return filesUnder(full);
    return entry.isFile() && entry.name.endsWith(".mjs") ? [full] : [];
  }));
  return nested.flat();
}

const files = (await Promise.all(["mcp-server", "packages", "scripts", "hooks"].map(filesUnder))).flat();
for (const file of files) {
  const result = await runCommand({ command: process.execPath, args: ["--check", file], timeoutMs: 5000 });
  if (!result.ok) { console.error(result.stderr || result.stdout); process.exit(1); }
}
console.log("JavaScript syntax checks passed. npm run typecheck performs the shipped-runtime JSDoc check.");
