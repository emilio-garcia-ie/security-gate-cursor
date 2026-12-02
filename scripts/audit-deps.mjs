#!/usr/bin/env node
import path from "node:path";
import { auditDependencies, dependencyAuditExitCode } from "@security-gate/core/dependency-audit";

const workspaceRoot = process.cwd();
try {
  const flags = process.argv.slice(2);
  if (flags.some((flag) => flag !== "--allow-network")) throw new Error("Usage: audit-deps.mjs [--allow-network]");
  const report = await auditDependencies({ outputPath: path.join(workspaceRoot, ".security-gate", "reports", "audit-deps-latest.json"), workspaceRoot, networkAllowed: flags.includes("--allow-network") });
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exitCode = dependencyAuditExitCode(report);
} catch (error) {
  process.stderr.write(`Security Gate dependency audit failed: ${error.message}\n`);
  process.exitCode = 2;
}
