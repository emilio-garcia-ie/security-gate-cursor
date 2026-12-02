#!/usr/bin/env node
// Compatibility command: render a specified stored run through the shared CLI.
// --run is required; there is no rescan, implicit report write or zero-finding fallback.
process.argv.splice(2, 0, "report");
await import("../packages/cli/bin/security-gate.mjs");
