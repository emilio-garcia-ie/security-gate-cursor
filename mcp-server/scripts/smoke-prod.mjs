#!/usr/bin/env node
import { runContractSmoke } from "./run-contract-smoke.mjs";
await runContractSmoke("smoke-prod", ["mcp-server/test/handbrake-contract.test.mjs"]);
