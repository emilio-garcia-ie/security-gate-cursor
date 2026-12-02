#!/usr/bin/env node
import { runContractSmoke } from "./run-contract-smoke.mjs";
await runContractSmoke("smoke-intel-layer2", ["mcp-server/test/intelligence-contract.test.mjs","packages/core/test/intelligence.test.mjs"]);
