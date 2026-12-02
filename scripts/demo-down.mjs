#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "@security-gate/core";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const services = { webapp: "webapp-target", agent: "agent-target" };
const target = (process.argv[2] ?? "").trim().toLowerCase();
if (target && !services[target]) {
  console.error(`Unknown demo target "${target}". Use webapp, agent, or omit it.`);
  process.exitCode = 2;
} else {
  const args = target ? ["compose", "stop", services[target]] : ["compose", "down"];
  const result = await runCommand({ command: "docker", args, cwd: root, timeoutMs: 60_000 });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exitCode = result.ok ? 0 : 2;
}
