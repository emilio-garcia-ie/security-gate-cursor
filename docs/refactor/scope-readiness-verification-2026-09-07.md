# Scope, recheck, and readiness verification — 2026-09-07

Implementation stayed in `<local recovery copy>`.
The original checkout, recovery archive, and unrelated user changes were preserved.
This record supplements the earlier verification reports; it is not release or
phase-gate approval.

## Implemented scope behavior

- Git status and diff parsing use NUL records, consume rename source fields, and
  retain status/rename metadata. Eligible dotfiles are no longer silently omitted.
- Staged scope reads index modes and object IDs, checks object sizes before reads,
  and materializes exact blob bytes. Symlinks, submodules, conflicts, deletions,
  binary files, missing content, and resource-limit omissions remain explicit.
- Index records are compared before/after materialization; concurrent index
  changes fail rather than produce a seemingly complete snapshot.
- Replacement refs cannot substitute staged content. Git calls disable optional
  locks, fsmonitor execution, lazy fetching, and transport protocols. Cached diff
  also disables external diff and text conversion.
- Workspace scope respects Git ignored/untracked behavior while retaining tracked
  paths. Non-Git traversal is bounded and refuses symlink traversal. Per-file,
  aggregate-size, file-count, inventory, and depth limits are enforced. Reaching
  exactly the selected-file limit is no longer falsely classified as an omission.
- Git scopes require the repository root. Unsupported or ambiguous path encodings
  and unavailable Git metadata fail explicitly, without choosing another scope.

## Recheck and public interfaces

Runs now record requested paths, selected content hashes, exclusions, limits,
ruleset hash, and project-policy hash. Recheck freezes the original requested
path set (including previously skipped requested paths), reads new bytes from the
same content source, and links the new run with `recheck_of`. New files cannot
enter silently, missing files cannot disappear from coverage, and empty rechecks
remain empty. Changed/unreadable policy or rules block recheck. Legacy records
without a reproducible contract require an explicit new check.

CLI remains `security-gate recheck --run <run-id>`. Cursor/MCP can now use:

```json
{"name":"security_gate_check","arguments":{"recheck_of":"<run-id>"}}
```

Do not supply `scope` with `recheck_of`; that combination is blocked. A deliberate
new scope requires a new check. The result schema declares `recheck_of`, and
partial execution results now set MCP `isError` as well as returning unknown.

## Engine-backed readiness

Default status runs no probe. Explicit `security_gate_status` with `probe=true`
checks the version and scans private known-safe/known-vulnerable Python fixtures
against the bundled offline rules. Both valid coverage and the expected rule
finding are required. Fixtures are removed and never appear as project scans.

The MCP handler supplies connection verification internally; it is not a model
argument. CLI `doctor --json` performs engine checks but cannot yet verify the
installed MCP connection. Consequently, even successful CLI engine checks remain
`installed_not_ready`, with `engine_ready=true`, until the host/MCP path is
verified. This is an intentional conservative intermediate state, not completion
of transactional installation or the full K02 doctor workflow.

Command output JSON is now parsed from bounded raw bytes before redaction.
Semgrep/auditor adapters redact extracted report fields and do not retain raw
source lines or unused diagnostic fields. A regression demonstrated that redacting
the JSON text first could corrupt valid output containing quoted secret examples.

## Evidence

| Verification | Observed result |
| --- | --- |
| Initial scope/recheck suite against old code | All eight original regressions failed for their intended behaviors |
| Initial readiness suite | Four RED failures because the shared self-check service was absent |
| MCP recheck regression before registration change | Unknown result instead of the expected fixed-scope control pass |
| Raw scanner JSON regression before parsing fix | Valid machine output became failed; now findings survive with redacted fields |
| `npm run check` | Final run: 111 passed, zero failed/skipped/cancelled |
| `node scripts/verify-bundle.mjs` | Passed isolated MCP/supervisor/rules, missing-engine readiness, network denial and failure contracts; 13 tools |
| `node packages/cli/bin/security-gate.mjs doctor --json` | Exit 2, `installed_not_ready`, `engine_ready=false`: Semgrep unavailable on this machine |
| `git fsck --full --no-reflogs` | Exit 0 |
| `git diff --check` | Only the two previously recorded user-file whitespace issues remain |

An intermediate full run reported 104/105 passing tests. Its full failure detail
was not retained, so its cause is not established. Three subsequent 108-test runs
passed, including two overlapping runs; later 109- and final 111-test full checks
also passed. This history is not evidence that intermittent failures are impossible;
release stability checks remain necessary.

Two final same-environment builds matched:

```text
bffb58f4cb2091ef21a6bf559056f41b93f1b633c94a48723bd15b00f921cf96  dist/mcp/index.mjs
acfd53e480dbc7a9bdf67c32c29eff6f032eafd3ca2a645d4ca46c2c0f0e39fc  dist/mcp/job-worker.mjs
f88e06ef013a919c71ae112ce77644fad45e53f92773c4939ee6edea3c3d9d39  dist/rules/default.yml
```

## Remaining boundaries and work

- Runtime checks used Node 22 and Git 2.48.1 on this macOS machine. No Windows,
  Linux, Node 24, marketplace installation, or actual Cursor usability claim follows.
- Semgrep success paths used controlled fake executables. A real supported engine
  must still detect the bundled fixture before actual readiness is established.
- Installation, upgrade, repair, rollback and uninstall remain unfinished. CLI
  verification of the packaged MCP launch is still needed.
- Optional vendors remain blocked. Receipts/jobs exist, but authorization binding,
  immutable vendor/container provenance and approved integration tests are pending.
- Scope confinement is not an OS sandbox against malicious concurrent same-user
  filesystem changes. Git ignores and policy/configuration evolution need broader
  host/OS validation. Non-UTF-8, backslash and colon paths are conservatively refused.
- The supported project policy is still the strict advanced-action policy schema;
  additional configurable static checks/thresholds need separately tested support.
- Real type checking, complete process-boundary lint, advisory disposition,
  release CI, documentation/accessibility work, and plan-ledger reconciliation
  remain outstanding. No release gate is approved by these fixture results.

Primary references rechecked on 2026-09-07:
[Git status format](https://git-scm.com/docs/git-status),
[Git index listing](https://git-scm.com/docs/git-ls-files),
[Git replacement/lazy-fetch controls](https://git-scm.com/docs/git), and
[Semgrep CLI](https://docs.semgrep.dev/cli-reference).
