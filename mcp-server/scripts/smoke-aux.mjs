#!/usr/bin/env node
import { runContractSmoke } from "./run-contract-smoke.mjs";
await runContractSmoke("smoke-aux", ["mcp-server/test/handbrake-contract.test.mjs","packages/cli/test/guided-workflow.test.mjs"]);
