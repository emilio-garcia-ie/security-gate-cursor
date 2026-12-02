# Upgrade, repair, uninstall and recovery — 2026-09-07

Working copy: `<local recovery copy>`.
This extends the earlier [fresh-install evidence](installation-verification-2026-09-07.md). Its statements that upgrade, repair and uninstall were unavailable are historical; the commands below are now implemented. No actual Cursor installation, original corrupted checkout, recovery archive or application repository was modified during verification.

## Implemented behavior

| Command | Contract |
| --- | --- |
| `upgrade --host cursor` | Requires an owned, intact install and a strictly newer supported `0.4.x` artifact. Validates a staged candidate before moving the prior install, then verifies the final installed location. Retains a byte-checked backup. |
| `repair --host cursor` | Requires ownership metadata and its original artifact manifest to remain valid. Accepts a trusted artifact of the same version; missing or damaged payload files are preserved in the backup before replacement. |
| `uninstall --host cursor` | Never executes plugin or engine code. Moves only the owned `security-gate` directory into a private transaction backup outside the plugin discovery directory. Does not recursively delete it. Included local reports/configuration move with the backup; project data elsewhere and unrelated plugins stay in place. |
| `recover --host cursor --transaction PATH` | Explicitly handles an interrupted upgrade, repair or uninstall. Verifies the lock, dead owner, exact transaction location, ownership records and backup inventory before any move. Restores uncommitted changes or retains a committed operation. Never launches a candidate or engine. |

All four accept `--install-root EXISTING_DIRECTORY`, `--dry-run` and `--json`. Upgrade/repair also accept `--artifact PATH`. With no install-root override, the CLI targets the `security-gate` child under the user's existing `.cursor/plugins/local` directory. Setup still refuses every existing destination.

Dry-run performs validation only: no probe, lock creation, transaction creation, copy or rename. Successful mutations return recovery/backup locations. Exit 0 denotes the completed lifecycle action, not a project security verdict. Errors return exit 2 and JSON failure when requested. `host_verified` remains false.

## Safety and preservation

- Locks serialize lifecycle mutations. Existing unknown locks are not silently removed.
- Ownership binds the recorded plugin name, host, version, install UUID, artifact checksum and exact canonical destination. These local records are not publisher signatures or protection against a malicious process running as the same user.
- Inventories are bounded to 500 entries, 12 directory levels, 16 MB per file and 64 MB total. Symlinks and special files are refused.
- Upgrade requires current artifact integrity. Repair tolerates missing/damaged payloads but refuses missing or corrupt ownership/manifest evidence. Both refuse unexpected files/directories rather than silently discarding or relocating them.
- The prior directory is hashed before staging and rechecked before replacement. Ownership and backup integrity are checked again after the final probe. Concurrent changes stop the operation.
- Replacement requires both staged and final engine-backed readiness. Unlike a fresh install, a replacement does not commit `installed_not_ready`: a failed/missing engine or broken MCP restores the previous installation when its bytes and ownership are still verifiable.
- Backup/ownership changes that prevent a safe rollback leave evidence and the operation lock in place for review. No unrelated destination is overwritten to force recovery.
- Uninstall retains the entire owned directory, including bounded extra regular files such as local reports. No backup pruning or project-data deletion option was added.
- Transaction journals distinguish preparation, backup, installed-but-unverified, commit and rollback. Recovery checks physical state as well as journal intent, including a crash between a rename and the next journal write.

## Verification performed

The eight original lifecycle-operation tests and five original recovery tests were first run RED, failing on missing exported implementations. GREEN implementation followed, then additional ownership-change and rename-window crash cases were added.

| Check | Result |
| --- | --- |
| `node --test packages/cli/test/lifecycle-operations.test.mjs packages/cli/test/lifecycle-recovery.test.mjs` | Focused lifecycle behavior, denial and crash-recovery tests pass. |
| `npm run check` | Final full run: **143 tests passed**, zero failed, cancelled or skipped. The earlier implementation-stage full run also passed 138/138 before the additional tests. |
| `npm run verify:artifact` | Pass: isolated MCP/supervisor checks plus standalone CLI setup, doctor, damaged-payload repair, versioned upgrade and recoverable uninstall. |
| `npm run build` twice | Both builds produced the same manifest checksum below. Same-environment determinism only; not a fresh-install or cross-platform reproducibility claim. |
| `node packages/cli/bin/security-gate.mjs doctor --json` | Actual machine: exit 2, `mcp_verified: true`, `engine_ready: false`, `host_verified: false`. Semgrep remains unavailable. |
| `git fsck --full --no-reflogs` | Exit 0. |
| `git diff --check` | Only the preserved baseline whitespace findings at `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15`. |

The recovery tests use a real child process terminated with `SIGKILL` at preparation, immediately after each rename, installed-unverified, and committed checkpoints. They also cover interrupted uninstall, replay refusal, live-owner refusal, wrong transaction paths, backup tampering and unrelated new destinations. A separate test exercises the public recovery CLI and verifies machine-readable output and restored bytes.

The standalone verifier copies the candidate to paths containing spaces/non-ASCII characters with no runtime `node_modules`, uses an unrelated application directory, and checks application policy bytes after all operations. Its Semgrep executable and upgrade-version metadata are **test fixtures**, not evidence for real engine compatibility or a new release.

```text
04cbdfbc27021257942595ebd8eadff3d8311d641cc8a00584b89d8a89471fb3  dist/cursor/artifact.json
623554190dc5dc8de7286c493e1876ea300afb0e38e70eb6dcf63d9439ba7977  dist/cli/index.mjs
```

## Usage

Run these from the source checkout or invoke the bundled CLI by its absolute path. Replace placeholder paths with the trusted artifact and the existing local-plugin parent. Start with dry-run.

```sh
node packages/cli/bin/security-gate.mjs upgrade --host cursor --artifact /absolute/path/to/newer-artifact --install-root /absolute/path/to/local-plugins --dry-run --json
node packages/cli/bin/security-gate.mjs repair --host cursor --artifact /absolute/path/to/same-version-artifact --install-root /absolute/path/to/local-plugins --dry-run --json
node packages/cli/bin/security-gate.mjs uninstall --host cursor --install-root /absolute/path/to/local-plugins --dry-run --json
node packages/cli/bin/security-gate.mjs recover --host cursor --install-root /absolute/path/to/local-plugins --transaction /absolute/path/to/.security-gate-install-UUID --dry-run --json
```

Remove `--dry-run` only to perform that action. Recovery requires the exact matching transaction reported by the operation or derived from its validated version-2 lock. Do not remove a lock manually merely because an operation appears slow. Use a trusted source CLI/candidate for recovery when the active installation is absent or damaged.

## Remaining limitations / unfinished plan work

- No real Cursor host, real Semgrep, Windows/Linux, marketplace installation or representative-user validation occurred. No release gate is approved.
- Version-1 fresh-setup locks/journals are not auto-recoverable through the new recovery command. Unknown/legacy locks, missing ownership records and interrupted recovery-mutex state require manual review. Fresh-setup crash recovery remains unfinished.
- Only same-filesystem rename transactions are supported. A cross-device move fails; there is no destructive copy/delete fallback.
- Process interruption is tested, not sudden power loss, filesystem failure, or hostile same-user concurrent path swaps. Directory durability and stronger crash-recovery guarantees need separate verification before release claims.
- Recovery is for interrupted transactions, not a general downgrade or undo command for an already completed upgrade. Backups are retained; automatic backup pruning and committed-version rollback are not exposed.
- CLI upgrades support the current `0.4.x` line only. The strict artifact allowlist and manifest contracts need an explicit migration when package layout or release line changes.
- The old plan ledger still needs reconciliation; no task status was silently marked complete. The current lint and `typecheck` commands remain narrower than the final planned quality gates.
- Advanced vendor/lab authorization integration and pinned container provenance remain unfinished; active optional operations remain disabled.
- Cursor workflow copy, onboarding/privacy documentation, release CI/SBOM/advisory disposition, clean-install/cross-platform verification and usability testing remain unfinished. Cross-host packaging remains out of scope.
