import fs from "node:fs/promises";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createJobManager } from "../../../packages/core/src/jobs.mjs";
import { registerManagedJobTools } from "../../lib/managed-jobs.mjs";
const root = process.argv[2];
const manager = createJobManager();
const job = await manager.start({ workspaceRoot: root, operation: "fixture", command: process.execPath,
  args: ["-e", "setInterval(()=>{},1000)"], timeoutMs: 10000 });
await fs.writeFile(path.join(root, "fixture-job.json"), JSON.stringify({ run_id: job.run_id }));
const server = new McpServer({ name: "managed-job-fixture", version: "1" });
registerManagedJobTools(server, { manager, resolveWorkspaceRoot: () => root });
server.server.onclose = () => { void manager.close(); };
process.on("SIGTERM", async () => { await manager.close(); process.exit(0); });
await server.connect(new StdioServerTransport());
