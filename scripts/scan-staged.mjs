#!/usr/bin/env node
import { checkWorkspace } from "@security-gate/core";

const result = await checkWorkspace({ workspaceRoot: process.cwd(), scope: "staged" });
process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
process.exitCode = result.state !== "completed" ? 2 : result.verdict === "findings" ? 1 : 0;
