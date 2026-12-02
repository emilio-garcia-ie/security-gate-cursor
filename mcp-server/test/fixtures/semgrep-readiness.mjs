// Controlled fake executable for CLI/MCP contract tests; not a scanner.
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
if (process.argv.includes("--version")) {
  process.stdout.write("1.100.0\n");
} else {
  const mode = (await fs.readFile(path.join(path.dirname(fileURLToPath(import.meta.url)), "mode"), "utf8")).trim();
  const file = process.argv.at(-1);
  await fs.access(path.resolve(file));
  const findings = mode === "valid" && file === "vulnerable.py" ? [{ check_id: "security-gate-hardcoded-password", path: file,
    start: { line: 1 }, extra: { message: "Fixture", severity: "ERROR" } }] : [];
  process.stdout.write(JSON.stringify({ results: findings, errors: [], paths: { scanned: [file] } }));
  process.exitCode = findings.length ? 1 : 0;
}
