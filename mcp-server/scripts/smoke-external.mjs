#!/usr/bin/env node
import { runContractSmoke } from "./run-contract-smoke.mjs";
await runContractSmoke("smoke-external", ["mcp-server/test/optional-discovery.test.mjs","mcp-server/test/semgrep-compat.test.mjs"]);
