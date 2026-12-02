# Managed-job implementation evidence — 2026-09-07

Working copy: `<local recovery copy>`.
This continues the approved Cursor-only completion work. It does not approve a
phase gate, enable a vendor, or supersede the earlier verification record.

## Changes verified

- Run storage now rejects traversal IDs, links in state paths, linked result
  files, and record/path identity mismatches. Exclusive run-directory reservation
  prevents replacement of existing records; validated result files are written
  atomically through the shared storage helper. An interrupted reservation remains
  unreadable rather than appearing successful.
- A shared internal job manager now maintains bounded jobs, owner identity,
  supervisor PID, timestamps, redacted bounded terminal logs, and atomic records.
  Limits are eight active jobs, 1,000 retained manager entries, 290 seconds per
  requested command, bounded input, and bounded output. Windows job starts are
  explicitly disabled pending process-tree validation.
- The supervisor receives its request through stdin, not process arguments or a
  persisted command file. The open pipe acts as an owner lease. Owner death closes
  the pipe and triggers process-group cleanup. The worker's vendor process shares
  its group; parent-side cleanup also handles supervisor crashes.
- Recovery validates local records and marks dead-owner running jobs failed.
  It never terminates a PID read from disk. Live or possibly reused owner PIDs
  remain pending; another server's active jobs are not claimed or cancelled.
- `security_gate_cancel` now calls the manager instead of returning a fixed
  placeholder. It rejects unknown, terminal, foreign-workspace, and non-owned jobs.
  It accepts an optional workspace root and returns structured/text parity.
- The server performs local startup recovery and closes owned jobs on disconnect
  or termination. The distribution includes `dist/mcp/job-worker.mjs` beside the
  MCP entrypoint. No optional tool discovery or network probe was added to startup.

Job records use their own versioned execution schema and always have
`verdict=unknown`, including successful exit-zero commands. This prevents generic
process success from becoming a security pass. Future adapters must separately
validate scanner evidence and authorization.

## RED/GREEN evidence

1. All three new run-storage tests failed against the old implementation. The
   observed failures were missing rejection of escaping links, invalid identity,
   and linked result reads. All now pass, including immutable-record controls.
2. The initial five job contract tests failed because no shared manager existed.
   The suite now has ten passing tests covering execution, cancellation, timeout,
   overflow, failure, close, workspace ownership, symlinks, invalid records,
   live-owner recovery, and process-tree cleanup.
3. The MCP cancellation fixture initially failed to initialize because the shared
   adapter was absent. It now cancels an actual internally started job and rejects
   a second cancellation with structured error output.
4. Crash tests waited until the fixture vendor and descendant were running before
   killing either the owner or the supervisor. Both processes were confirmed gone
   afterward using bounded liveness checks. A separate test cancels an already
   running SIGTERM-resistant process tree.

## Final checks

| Command | Result |
| --- | --- |
| `npm run check` | Exit 0; 89 tests passed, zero failed/skipped/cancelled |
| `node --test packages/core/test/jobs.test.mjs` | Exit 0; 10 tests passed |
| `node --test mcp-server/test/managed-jobs.test.mjs mcp-server/test/mcp-harness.test.mjs` | Exit 0; 4 tests passed |
| `npm run build` | Exit 0; repeated builds match below |
| `node scripts/verify-bundle.mjs` | Exit 0; isolated MCP and supervisor bundles, 13 tools, rules, network denial, unknown-job cancellation, missing-engine failure |
| `git fsck --full --no-reflogs` | Exit 0 |
| `git diff --check` | Only the two previously documented user-file whitespace issues remain |

```text
d4800c039287de8b47f27303087a753f585500cec181c5c97d880acd46b41059  dist/mcp/index.mjs
acfd53e480dbc7a9bdf67c32c29eff6f032eafd3ca2a645d4ca46c2c0f0e39fc  dist/mcp/job-worker.mjs
f88e06ef013a919c71ae112ce77644fad45e53f92773c4939ee6edea3c3d9d39  dist/rules/default.yml
```

These are same-environment builds of the existing dirty working tree, not clean
release-build or cross-platform reproducibility evidence. `typecheck` remains
syntax-only and the existing lint rule is not a complete subprocess-boundary audit.

## Limits and unfinished work

- This implements and tests the local managed-job infrastructure underlying X03/X04;
  it does not complete X05/X06 vendor and container authorization integration.
  Advanced MCP actions remain default-blocked, and no public arbitrary-command
  start interface was added.
- CLI cancellation of an MCP-owned job still needs a safe owner-channel design;
  opening job files and signalling their PIDs is explicitly not an acceptable fix.
- Process-tree tests ran on this macOS machine. Windows is disabled; Linux and
  Node 24 were not validated here. Detached/daemonizing or hostile executables
  require stronger containment; this supervisor is not an OS sandbox.
- No real vendor, Docker mutation, network request, paid model, or real Semgrep
  engine ran. Pinned vendor provenance and permission integration remain pending.
- Engine-backed doctor/setup, safe lifecycle operations, exact fixed-path recheck,
  remaining Git scope edge cases, release CI/advisory resolution, and actual Cursor
  host/usability validation remain outstanding. The plan ledger still needs
  reconciliation; no owner approval or full-plan completion is claimed.
- Run/job storage rejects observed symlink paths but is not a guarantee against
  concurrent malicious directory swaps by another same-user process. Broader log
  privacy review also remains part of the release gate.

The supervisor design was checked against the
[Node 22 child-process documentation](https://github.com/nodejs/node/blob/v22.x/doc/api/child_process.md)
on 2026-09-07; the cleanup claims above are limited to the actual fixture evidence.
