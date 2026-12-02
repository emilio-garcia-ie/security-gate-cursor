#!/usr/bin/env node
import { runContractSmoke } from "./run-contract-smoke.mjs";
await runContractSmoke("smoke-semgrep", ["mcp-server/test/semgrep-compat.test.mjs","packages/core/test/semgrep-coverage.test.mjs"]);
