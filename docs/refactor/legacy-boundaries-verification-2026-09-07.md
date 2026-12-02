# Legacy boundary verification — 2026-09-07

Working copy: `<local recovery copy>`.
This is an additional implementation batch, not a release approval or a replacement for earlier evidence. Existing user changes and the original checkout were preserved.

## Implemented

- Confined reads validate allocation limits, reject nonregular files before opening, and use nonblocking/no-follow flags where available, with a second file-type check after opening. FIFO fixtures no longer hang waiting for a writer.
- Handbrake environment reads are confined, bounded and strict UTF-8. Malformed declarations and executable expressions are rejected. Diagnostics do not echo database values. Dynamic authorization remains false.
- Project profiling moved into the shared core. Malformed package metadata, unsafe paths and read failures no longer become apparently successful empty profiles. Hints remain descriptive and never recommend enabled dynamic execution.
- `handbrake_scan` and `project_profile` have declared output schemas, matching structured/text results and explicit tool errors. Their `metadata-1` schema always uses `verdict=unknown`; it is deliberately distinct from a v2 security-scan result. Stored-report failures are also structured, non-clean and do not rescan.
- Doctor and the MCP harness share one executor-backed SDK transport. The harness captures bounded/redacted diagnostics, exit status and the current operation; it bounds callbacks and waits for termination, including a server that ignores SIGTERM. Operation labels are local test labels, not negotiated JSON-RPC request IDs.

## RED/GREEN evidence

Before implementation, all six new metadata/storage cases failed for the intended unsafe-read, malformed-input, missing-structured-error, FIFO or allocation-limit behavior. All three new adversarial harness cases also failed: missing exit diagnostics, missing overflow diagnostics and a surviving noncooperative fixture process.

After implementation:

| Command | Result |
| --- | --- |
| `node --test mcp-server/test/legacy-read-safety.test.mjs packages/core/test/storage-read-safety.test.mjs mcp-server/test/handbrake-contract.test.mjs` | 8 passed, no failures/skips |
| `node --test mcp-server/test/mcp-harness-boundaries.test.mjs mcp-server/test/mcp-harness.test.mjs packages/cli/test/doctor.test.mjs` | 13 passed, no failures/skips |
| `npm run check` | Passed; 182 tests, zero failures, cancellations, skips or TODOs |
| `npm --prefix mcp-server run smoke:all` | Passed, offline fixtures |
| `npm --prefix mcp-server run smoke:intel` | Passed, offline fixtures |
| `npm run verify:reproducible` | Both same-environment builds matched |
| `npm run verify:artifact` | Isolated MCP/supervisor and standalone CLI/lifecycle checks passed using fake engines |
| `node packages/cli/bin/security-gate.mjs doctor --json` | Exit 2: `installed_not_ready`; MCP verified, real Semgrep not ready, host not verified |
| `git fsck --full --no-reflogs` | Exit 0 |
| `git diff --check` | Exit 2 only for preserved baseline whitespace in `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15` |

Repeated-build artifact-manifest checksum:

```text
7814c9e3aa015520fe6a99edae9ece48a285f412aa02ba45bdd1c31761beee9e
```

The checks above preceded this documentation-only evidence update. They do not establish cross-platform reproducibility or actual Cursor support.

## Compatibility and remaining limits

The environment parser deliberately supports a narrow, non-executing declaration format, not full shell/dotenv syntax. Python manifest detection remains text hints, not full parsing. These filesystem changes are not a guarantee against hostile same-user parent-directory swaps or untested Windows races. The FIFO regression fixture is local POSIX evidence, not a Windows result.

Remaining implementation includes the other legacy MCP output contracts, trusted host-root authority, static type tooling, safety-branch coverage gates, full release/SBOM/advisory checks, documentation reconciliation and plan-ledger reconciliation. Sensitive vendor/lab operations remain disabled pending reviewed pinned commands, container provenance, complete policy/receipt/job integration and host approval. Real Semgrep, actual Cursor installation, remote CI execution, accessibility/usability sessions and final owner release approval remain unverified. No dependency audit, system install, vendor action, publication or non-Cursor rollout was performed in this batch.
