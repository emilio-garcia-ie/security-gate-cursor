import * as z from "zod";

export function registerManagedJobTools(server, { manager, resolveWorkspaceRoot }) {
  server.registerTool("security_gate_cancel", {
    title: "Cancel an owned Security Gate job",
    description: "Cancel a running job owned by this server in the selected workspace. Unknown, completed, and foreign jobs are rejected. This does not authorize or start advanced actions.",
    inputSchema: { run_id: z.string(), workspaceRoot: z.string().optional() },
    outputSchema: { state: z.enum(["cancelled", "blocked", "failed", "completed"]), verdict: z.literal("unknown"), run_id: z.string(), reason: z.string() }
  }, async (args) => {
    let result;
    try { result = await manager.cancel({ workspaceRoot: await resolveWorkspaceRoot(args), runId: args.run_id }); }
    catch { result = { state: "failed", verdict: "unknown", run_id: args.run_id, reason: "Job cancellation could not be verified." }; }
    return { structuredContent: result, content: [{ type: "text", text: JSON.stringify(result, null, 2) }], isError: ["failed", "blocked"].includes(result.state) };
  });
}
