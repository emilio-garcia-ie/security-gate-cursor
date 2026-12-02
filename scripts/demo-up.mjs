#!/usr/bin/env node
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runCommand } from "@security-gate/core";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const targets = {
  webapp: { service: "webapp-target", envVar: "SECURITY_GATE_WEBAPP_PORT", label: "Web app" },
  agent: { service: "agent-target", envVar: "SECURITY_GATE_AGENT_PORT", label: "Agent UI" }
};

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") { server.close(); reject(new Error("The local demo listener did not expose a numeric port.")); return; }
      server.close((error) => error ? reject(error) : resolve(address.port));
    });
  });
}

const key = ((process.argv[2] ?? process.env.DEMO_TARGET ?? "webapp").trim().toLowerCase());
const target = targets[key];
if (!target) {
  console.error(`Unknown demo target "${key}". Use webapp or agent.`);
  process.exitCode = 2;
} else {
  const port = await freePort();
  const result = await runCommand({ command: "docker", args: ["compose", "up", "-d", target.service], cwd: root, env: { [target.envVar]: String(port) }, timeoutMs: 120_000 });
  if (!result.ok) {
    console.error(result.stderr || "Docker Compose failed.");
    process.exitCode = 2;
  } else {
    console.log(`Started ${target.service}: http://127.0.0.1:${port}/`);
    console.log(`Stop it with: npm run demo:down -- ${key}`);
  }
}
