#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_RULESET, runCommand } from "@security-gate/core";
import { runHandbrakeScan } from "../mcp-server/lib/handbrake.mjs";
import { runSemgrepAction } from "../mcp-server/lib/semgrep-scan.mjs";

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const startedAt = performance.now();
const baseline = await runCommand({ command: "semgrep", args: ["scan", "--config", DEFAULT_RULESET, "--json", "--quiet", "--error", "--metrics=off", "--disable-version-check", "mcp-server"], cwd: repository, timeoutMs: 120_000 });
const baselineMs = Math.round(performance.now() - startedAt);
if (!baseline.ok && ![0, 1].includes(baseline.exitCode)) {
  console.error(`Baseline Semgrep failed: ${baseline.stderr}`);
  process.exitCode = 2;
} else {
  const wrappedStartedAt = performance.now();
  const wrapped = await runSemgrepAction({ action: "scan_path", workspaceRoot: repository, target_path: "mcp-server" });
  const wrappedMs = Math.round(performance.now() - wrappedStartedAt);
  const handbrake = /** @type {any} */ (await runHandbrakeScan(repository));
  const report = [
    "# Security Gate demo benchmark", "", "| Step | Wall time (ms) | State |", "|---|---:|---|",
    `| Raw local Semgrep | ${baselineMs} | exit ${baseline.exitCode} |`,
    `| Security Gate compatibility adapter | ${wrappedMs} | ${wrapped.state ?? "unknown"} |`,
    `| Handbrake | — | dynamic_allowed=${handbrake.dynamic_allowed} |`, ""
  ].join("\n");
  const output = path.join(repository, ".security-gate", "reports", "benchmark-latest.md");
  await fs.mkdir(path.dirname(output), { recursive: true, mode: 0o700 });
  await fs.writeFile(output, `${report}\n`, { mode: 0o600 });
  console.log(report);
}
