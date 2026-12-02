#!/usr/bin/env node
import { runContractSmoke } from "./run-contract-smoke.mjs";
await runContractSmoke("smoke-report", ["packages/cli/test/report-export.test.mjs", "packages/core/test/reports.test.mjs"]);
