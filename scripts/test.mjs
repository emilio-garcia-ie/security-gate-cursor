import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "../packages/core/src/execution.mjs";
import { assertSafetyCoverage } from "./coverage-policy.mjs";

export function assertCompleteTap(output) {
  const field = (name) => [...output.matchAll(new RegExp(`^# ${name} (\\d+)\\r?$`, "gm"))].at(-1)?.[1];
  if (!Number(field("tests")) || field("fail") !== "0" || field("cancelled") !== "0" || field("skipped") !== "0" || field("todo") !== "0" || field("tests") !== field("pass")) {
    throw new Error("Mandatory tests require a complete TAP summary with no failures, cancellations, skips or TODOs.");
  }
}

export async function runTests({ coverage = false } = {}) {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const files = [];
  for (const directory of ["packages/core/test", "packages/cli/test", "mcp-server/test"]) {
    for (const file of (await fs.readdir(path.join(root, directory))).sort()) if (file.endsWith(".test.mjs")) files.push(`${directory}/${file}`);
  }
  const result = await runCommand({ command: process.execPath, args: ["--test", "--test-reporter=tap", ...(coverage ? ["--experimental-test-coverage"] : []), ...files],
    cwd: root, timeoutMs: 300000, maxOutputBytes: 5000000, onStdout: (chunk) => process.stdout.write(chunk) });
  if (result.stderr) process.stderr.write(result.stderr);
  if (!result.ok) throw new Error("Mandatory test runner failed.");
  assertCompleteTap(result.stdoutBuffer.toString("utf8"));
  if (coverage) {
    assertSafetyCoverage(result.stdoutBuffer.toString("utf8"));
    console.log("Safety coverage policy passed.");
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.slice(2).some((arg) => arg !== "--coverage")) throw new Error("Unknown test-runner option.");
    await runTests({ coverage: process.argv.includes("--coverage") });
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
