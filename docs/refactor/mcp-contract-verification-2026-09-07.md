# MCP output-contract verification — 2026-09-07

Working copy: `<local recovery copy>`. This record supplements earlier evidence; it does not mark release gates or plan tasks complete.

## Changes and compatibility

- All 13 registered tools now advertise output schemas. Shared result/compatibility registration replaces duplicate text serialization and provides explicit runtime checks.
- The five compatibility tools return versioned `legacy-1` metadata or denial results. Metadata cannot claim `pass`; only actual schema-2 Semgrep evidence may produce a scan verdict, subject to the core coverage invariants.
- Legacy JSON text remains available and matches structured output. This is not byte-for-byte field compatibility: schema/state/verdict fields are added, private paths are sanitized, and credential containers are replaced with `[REDACTED]`. Consumers that previously read nested credential fields need adjustment.
- `intel_refresh` and `layer2_brief` are extracted from the MCP entrypoint into a dedicated adapter, with dependency-output schemas and explicit failures. Refresh error diagnostics record observed destination attempts rather than claiming no network activity after a later failure.
- Brief Markdown remains first for existing consumers; a second text block serializes the structured v2 evidence including `brief`. Missing, stale, corrupt and symlinked snapshots remain non-clean. Read-only brief generation leaves cached bytes untouched. The response uses the original snapshot run ID when available, and an unstored response ID for missing/error evidence.
- Reports, intelligence and compatibility outputs reuse the same best-effort privacy sanitizer. Brief context is bounded to 2,000 characters, escaped and labeled user-provided. Invalid argument shapes are protocol errors, distinct from structured execution errors.

## Test evidence

Five new intelligence tests initially failed because schemas/structured output were absent. One unsafe-storage fixture was corrected to create its symlink after startup, isolating the handler from existing startup-recovery behavior; its fetch function is forcibly replaced to prevent external requests. An oversized-input assertion was corrected to expect the SDK's protocol error, not a handler-level tool error. Two additional legacy tests failed before their implementation. Two further regression tests cover complete/partial refresh evidence and rejection of fabricated verdicts.

| Check | Observed result |
| --- | --- |
| `node --test mcp-server/test/intelligence-output.test.mjs mcp-server/test/legacy-output.test.mjs` | 9 passed; zero failures/skips |
| `npm run check` | Passed: 191 tests, zero failures, cancellations, skips or TODOs |
| `npm --prefix mcp-server run smoke:all` | Passed; 13 tools; offline fixtures |
| `npm --prefix mcp-server run smoke:intel` | Passed; offline fixtures |
| `npm run verify:reproducible` | Two same-environment build checksums matched |
| `npm run verify:artifact` | Passed isolated MCP/supervisor and standalone CLI/lifecycle checks with fake engines |
| `node dist/cli/index.mjs doctor --artifact dist/cursor --json` | Exit 2: MCP verified, engine not ready, host not verified |
| `git fsck --full --no-reflogs` | Exit 0 |
| `git diff --check` | Only preserved baseline whitespace at `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15`; exit 2 |

Artifact-manifest checksum:

```text
9408c75fdef82e1721d34cb018aa3bfdc6726bda84ed80b942d156ac90ceed55
```

These checks preceded this documentation-only update. API fixtures replace fetch entirely; they contact neither OSV nor CISA. Real Semgrep readiness, actual Cursor installation and remote CI execution are not established by these results. No real plugin installation, system package install, vendor execution or publication occurred.

The final quickstart check exposed an incorrect development command: `node dist/cli/index.mjs doctor --json` resolves the checkout itself as an installed artifact and fails on missing `artifact.json`. The guide now supplies `--artifact dist/cursor` for development doctor/setup. The corrected doctor command was executed and returned the honest readiness result above; no automatic artifact fallback was added to runtime code.

## Limits and unfinished work

Declared schemas do not mean exhaustive validation of every nested evidence field: the common scan schema still has extensible scope/provenance and general finding/error collections. Known upstream OSV/KEV extension fields remain permitted. Result state/coverage consistency is additionally checked in executable code. This batch is not proof of hostile same-user filesystem race protection, comprehensive secret detection, or host-root authorization.

Remaining implementation includes trusted host-root authority, deeper nested-evidence contracts, static type tooling, safety-branch thresholds, reviewed vendor/lab authorization integration and immutable tool provenance, release/SBOM/advisory gates, complete documentation migration and plan-ledger reconciliation. Real engine/host validation, accessibility and representative-user sessions, and owner release approval remain separate requirements. Advanced vendor/lab execution stays disabled; other hosts remain outside this release scope.

Primary reference rechecked on 2026-09-07: [MCP tools specification, 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/server/tools), structured results/output schema/error-handling sections. This versioned specification is used for the contract distinction; it does not establish that the installed SDK or any host supports every later protocol capability.
