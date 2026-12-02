#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "@security-gate/core";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const demo = path.join(root, "demo");
const repositories = [
  { name: "cursor-webinar-sec", url: "https://github.com/mascarock/cursor-webinar-sec.git" },
  { name: "damn-vulnerable-llm-agent", url: "https://github.com/ReversecLabs/damn-vulnerable-llm-agent.git" }
];

if (process.env.SECURITY_GATE_ALLOW_DEMO_NETWORK !== "1") {
  console.error("Demo cloning is network-disabled. Re-run with SECURITY_GATE_ALLOW_DEMO_NETWORK=1 after reviewing the repository URLs.");
  process.exitCode = 2;
} else {
  const git = await runCommand({ command: "git", args: ["--version"], cwd: root, timeoutMs: 5_000 });
  if (!git.ok) {
    console.error("Git is not available on PATH.");
    process.exitCode = 2;
  } else {
    await fs.mkdir(demo, { recursive: true, mode: 0o700 });
    for (const repository of repositories) {
      const destination = path.join(demo, repository.name);
      try { await fs.access(destination); console.log(`demo/${repository.name} already exists — skip`); continue; } catch {}
      const clone = await runCommand({ command: "git", args: ["clone", "--", repository.url, destination], cwd: demo, timeoutMs: 120_000 });
      if (!clone.ok) {
        console.error(`git clone failed for ${repository.name}: ${clone.stderr}`);
        process.exitCode = 2;
        break;
      }
    }
  }
}
