#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "@security-gate/core";

const directory = path.dirname(fileURLToPath(import.meta.url));
const repository = path.resolve(directory, "..", "..");
const onboard = path.join(repository, "scripts", "onboard.mjs");
const result = await runCommand({ command: process.execPath, args: [onboard, "--dry-run"], cwd: repository, env: { SECURITY_GATE_LOCALE: "en" }, timeoutMs: 15_000 });
if (!result.ok || (!result.stdout.includes("Done") && !result.stdout.includes("next steps"))) {
  console.error("[smoke-onboard] FAIL", result.stderr || result.stdout);
  process.exitCode = 1;
} else {
  console.error("[smoke-onboard] OK");
}
