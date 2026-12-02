#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "@security-gate/core";

const directory = path.dirname(fileURLToPath(import.meta.url));
const repository = path.resolve(directory, "..", "..");
const script = path.join(repository, "scripts", "export-final-report.mjs");
const result = await runCommand({ command: process.execPath, args: [script, "--workspace", repository], cwd: repository, timeoutMs: 30_000, maxOutputBytes: 20 * 1024 * 1024 });
let output;
try { output = JSON.parse(result.stdout.trim().split("\n").at(-1) || "{}"); } catch { output = {}; }
if (!result.ok || !output.written) {
  console.error("[smoke-report] FAIL", result.stderr || result.stdout);
  process.exitCode = 1;
} else {
  const markdown = await fs.readFile(output.written, "utf8");
  const missing = ["## Handbrake", "## Semgrep", "## Executive summary"].filter((heading) => !markdown.includes(heading));
  if (missing.length) {
    console.error(`[smoke-report] FAIL missing sections: ${missing.join(", ")}`);
    process.exitCode = 1;
  } else console.error("[smoke-report] OK", output.written);
}
