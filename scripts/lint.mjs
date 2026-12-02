import { readdir } from "node:fs/promises";
import path from "node:path";
import { processPolicyViolations } from "./process-policy.mjs";

async function filesUnder(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const nested = await Promise.all(entries.map(async (entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory() && !["node_modules", ".git"].includes(entry.name)) return filesUnder(full);
    return entry.isFile() && entry.name.endsWith(".mjs") ? [full] : [];
  }));
  return nested.flat();
}

const violations = [];
for (const file of (await Promise.all(["mcp-server", "packages", "scripts", "hooks"].map(filesUnder))).flat()) {
  const text = await (await import("node:fs/promises")).readFile(file, "utf8");
  violations.push(...processPolicyViolations(file, text));
}
if (violations.length) {
  console.error(violations.join("\n"));
  process.exit(1);
}
