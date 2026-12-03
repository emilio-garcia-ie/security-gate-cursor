import * as z from "zod";
import { assertResult } from "../../packages/core/src/results.mjs";

export const v2ResultOutput = {
  schema_version: z.literal("2"), run_id: z.string().min(1), recheck_of: z.string().optional(),
  state: z.enum(["completed", "partial", "failed", "blocked", "cancelled", "not_run"]),
  verdict: z.enum(["pass", "findings", "unknown"]),
  started_at: z.string(), completed_at: z.string(),
  scope: z.object({}).passthrough(),
  coverage: z.object({ requested: z.number().int().nonnegative(), scanned: z.number().int().nonnegative(), skipped: z.number().int().nonnegative(), not_applicable: z.number().int().nonnegative().optional(), errors: z.number().int().nonnegative() }),
  findings: z.array(z.unknown()), provenance: z.object({}).passthrough(),
  limitations: z.array(z.string()), errors: z.array(z.unknown()),
  // Present only when the caller asked for a dependency audit; a separate result with its own state and verdict.
  dependency_audit: z.object({ run_id: z.string(), state: z.enum(["completed", "partial", "failed", "blocked", "cancelled", "not_run"]),
    verdict: z.enum(["pass", "findings", "unknown"]) }).passthrough().optional(),
  // Present with dependency_audit: known malware, recent releases and, when asked, GuardDog. Also a separate result.
  malicious_packages: z.object({ run_id: z.string(), state: z.enum(["completed", "partial", "failed", "blocked", "cancelled", "not_run"]),
    verdict: z.enum(["pass", "findings", "unknown"]) }).passthrough().optional(),
  // Present only when the caller asked for the agent-setup check (MCP configuration, agent instructions, agent permissions). Also a separate result.
  agent_security: z.object({ run_id: z.string(), state: z.enum(["completed", "partial", "failed", "blocked", "cancelled", "not_run"]),
    verdict: z.enum(["pass", "findings", "unknown"]) }).passthrough().optional()
};

export function v2ToolResponse(result) {
  assertResult(result);
  z.object(v2ResultOutput).passthrough().parse(result);
  return { structuredContent: result, content: [/** @type {{ type: "text", text: string }} */ ({ type: "text", text: JSON.stringify(result, null, 2) })],
    isError: ["failed", "partial", "blocked", "cancelled"].includes(result.state) || [result.dependency_audit, result.malicious_packages, result.agent_security].some((extra) => ["failed", "partial", "blocked", "cancelled"].includes(extra?.state)) };
}
