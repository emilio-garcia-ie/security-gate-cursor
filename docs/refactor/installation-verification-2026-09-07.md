# Fresh-install and packaged-doctor verification — 2026-09-07

Working copy: `<local recovery copy>`.
Environment exercised: macOS, Node v22.23.1. No real Cursor configuration was changed. The corrupted original checkout and recovery archive were not touched.

## Implemented in this batch

- `packages/cli/src/doctor.mjs` uses the installed MCP SDK over the shared asynchronous executor. It negotiates initialization, requests the explicit offline readiness probe, checks structured/text parity and fixture evidence, and bounds protocol input/output, execution time and child cleanup.
- The shared executor now exposes bounded interactive input and raw-output observers. There is no second production process-spawning implementation for doctor.
- `doctor --json` validates the selected artifact before launching it. It verifies MCP and engine readiness independently of Cursor loading (`host_verified: false`). Missing, malformed, contradictory, timed-out, overflowed or wrong-ruleset evidence cannot establish readiness. Invalid artifacts return a JSON failure with exit code 2.
- `setup --host cursor` supports **fresh installs only**, dry-run, ownership metadata, an exclusive operation lock, staging outside the plugin discovery directory, checks at both staged and final locations, and recoverable rollback after final MCP failure. Every existing destination is refused, including an owned prior installation. Project files, policy, caches and reports are not inputs to setup.
- Missing Semgrep leaves a valid fresh installation in `installed_not_ready`, exit code 2. A broken MCP candidate is not kept at the active destination. Failed candidates and transaction records are retained rather than deleted.
- `npm run build` generates self-contained CLI/MCP/worker bundles and an allowlisted candidate in `dist/cursor`. Its manifest records every shipped file's byte count and SHA-256. Validation rejects unknown files, symbolic links, changed content, version mismatches and unexpected launch configuration. Generated output paths are checked before writes.
- The remaining session hook now uses a quoted plugin-root path. Its legacy content and the older skill/rules still need the planned UX rewrite.
- The CLI declares the already-used MCP SDK version `1.12.0` directly. Root lockfile metadata was updated offline with `--package-lock-only --ignore-scripts --no-audit --no-fund`; no dependency version upgrade or live advisory query was performed.

## Evidence

Tests were written before the doctor/installer implementation. The six initial doctor tests failed on missing IO observers and the absent doctor module. The six initial artifact/lifecycle tests failed on absent implementation modules. Those failures were followed by GREEN runs and two additional boundary/concurrency tests.

| Command | Observed result |
| --- | --- |
| `npm run check` | Two final consecutive runs: **125 passed**, 0 failed, cancelled or skipped. This command currently includes subprocess lint, syntax checking and tests; the existing `typecheck` script is not full static type analysis. |
| `npm run build` | Success; two consecutive builds produced the same candidate manifest checksum below. This is same-environment determinism, not a clean-install or cross-OS reproducibility claim. |
| `npm run verify:artifact` | Success. Runs the isolated MCP/supervisor checks and standalone CLI install/doctor checks. |
| `node scripts/verify-install.mjs` | Standalone copy without `node_modules`: dry-run, fresh install, repeat refusal, missing-engine state, fake-engine readiness, ruleset checksum parity and unchanged unrelated project all pass. Paths contain spaces and non-ASCII characters. |
| `node packages/cli/bin/security-gate.mjs doctor --json` | Actual local machine: exit 2, `installed_not_ready`, `mcp_verified: true`, `engine_ready: false`, `host_verified: false`. Semgrep is unavailable. |
| `npm ls --all --offline` | Exit 0. Non-host esbuild binaries are optional platform dependencies, not installed local requirements. |
| `git fsck --full --no-reflogs` | Exit 0. |
| `git diff --check` | Only the two preserved baseline trailing-whitespace findings in `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15`. |

One intermediate aggregate run reported 121/123 passing tests; the next reproduced only the obsolete doctor assertion (122/123). The earlier second failure's details were not retained, so its cause is not claimed resolved. The obsolete assertion assumed doctor could never verify MCP; it was replaced with a missing-artifact rejection contract. The successful end-to-end MCP path is now independently exercised by doctor fixtures and the standalone artifact verifier. The final two full runs pass 125/125, but this evidence does not waive investigation of intermittent failures before release.

Candidate checksums:

```text
af45c9b28a324a8236287f198eb1229676a255a142a14d12c5a12566771b969b  dist/cursor/artifact.json
cbb459fe8051834a31355bc88cf0a44da6ae2b17e076fb7e862436f2b2b1095d  dist/cli/index.mjs
36815786929d965ed64b1f005dc169fac98dfb1e7182e33f3ede5966142a58c9  dist/mcp/index.mjs
e86f752ecd54098522e5504c7bf7e9631fdb684a5004060ee02c819ecc7da389  dist/mcp/job-worker.mjs
f88e06ef013a919c71ae112ce77644fad45e53f92773c4939ee6edea3c3d9d39  dist/rules/default.yml
```

## Using the development commands

From the recovered checkout, after a locked dependency install:

```sh
npm run build
npm run verify:artifact
node packages/cli/bin/security-gate.mjs doctor --json
```

To inspect a fresh installation without changing host files, supply an **existing** local-plugin directory:

```sh
node packages/cli/bin/security-gate.mjs setup --host cursor --install-root /absolute/path/to/local-plugins --dry-run --json
```

Removing `--dry-run` installs and executes the trusted candidate's offline MCP/engine probe. The default destination parent, when `--install-root` is omitted, is `~/.cursor/plugins/local`; this implementation requires that parent to exist and does not create arbitrary ancestor directories. It installs only the `security-gate` child. Use `--artifact /absolute/path/to/candidate` to select another trusted build. Doctor can inspect an installed copy with the same option, or be run as `node /path/to/security-gate/dist/cli/index.mjs doctor --json`.

Checksums establish integrity, **not publisher authenticity**. Do not point setup or doctor at an untrusted artifact: a successful probe executes its code. No installer downloads packages, pulls images or installs Semgrep. Diagnostic readiness is not a security verdict for the user's project.

## Still unfinished / no gate approval

- K01/K02: fresh-install tests and packaged doctor are implemented, but the entire lifecycle contract, interrupted-process recovery and real-engine acceptance are not complete. A process crash can leave a lock and transaction evidence requiring manual review; stale locks are intentionally not removed automatically. Atomic renames and local ownership checks do not protect against a hostile same-user process swapping filesystem objects concurrently.
- K03: upgrade, repair and uninstall are **not exposed**. Existing destinations are always refused. There is no automatic replacement, stale-link cleanup or destructive recovery path.
- K04/C01: candidate file/hash checks are implemented; full host manifest schema validation, clean-install reproducibility, advisory disposition, SBOM/provenance, release CI and approval gates remain unfinished. This candidate still contains legacy host guidance and is not release-ready.
- X05–X07: advanced vendor/lab integration and immutable container provenance remain unfinished. Their active operations stay disabled.
- U01/D01: concise Cursor commands, skill/rule/hook copy, complete onboarding/privacy/troubleshooting updates remain unfinished.
- Q01/G04: no real Cursor installation session, real Semgrep acceptance, Windows/Linux validation, five-person usability study or owner release approval occurred.
- The older on-disk plan ledger still needs reconciliation with verified implementation. No task or gate was silently marked complete in this batch. Cross-host work remains out of scope.

## Current official host references

Rechecked 2026-09-07: Cursor documents a local development plugin directory, reload/discovery checks, local-import policy restrictions and marketplace precedence in [Plugins — Test plugins locally](https://cursor.com/docs/plugins#test-plugins-locally). Its [plugin reference](https://cursor.com/docs/reference/plugins) documents plugin-root MCP configuration; the [hooks reference](https://cursor.com/docs/hooks) documents plugin-root-aware hook behavior. These documents justify packaging choices, but are not evidence that this candidate has loaded successfully in a real Cursor session.
