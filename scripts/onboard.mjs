#!/usr/bin/env node
const dryRun = process.argv.includes("--dry-run");
const keys = process.argv.includes("--keys") || process.argv.includes("--keys-only") || process.argv.some((arg) => arg.startsWith("--keys-profile="));

console.log("=== Security Gate onboarding ===");
console.log("This compatibility command no longer installs packages or overwrites Cursor configuration.");
console.log("From the source checkout: npm ci --ignore-scripts, then npm run build.");
console.log("Explicit setup: node dist/cli/index.mjs setup --host cursor --install-root <existing-plugin-directory>");
console.log("Inspect the built artifact: node dist/cli/index.mjs doctor --json");
console.log("No readiness check or installation has run. Doctor checks MCP and engine fixtures; actual Cursor loading still needs host validation.");
if (keys) console.log("Optional external-AI credentials are not required for the default local workflow and are never requested by onboarding.");
if (dryRun) console.log("Done: dry-run completed without changing dependencies, links, or host configuration.");
