# Security Gate v0.4 development workflow

Status: development candidate, not an approved Cursor release. This page describes the implemented v0.4 path; older tier/vendor setup instructions are not evidence that an optional integration works.

## What it does

Check selected code locally, understand findings and missing coverage, review a deliberate fix, and recheck the recorded scope. The plugin supplies Cursor commands and guidance; its local MCP server executes the checks. No hosted dashboard or account is required.

The source checkout supports Node 22 or 24. From a trusted checkout, the development path is three commands:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
node dist/cli/index.mjs doctor --artifact dist/cursor --json
```

This builds and tests readiness; it does **not** install the plugin in Cursor. Dependency installation contacts npm. Doctor starts the packaged MCP server and checks a local Semgrep executable against safe and vulnerable fixtures. If Semgrep is missing, doctor exits 2 with `installed_not_ready`. It does not install an engine automatically. Even `ready` does not establish that Cursor loaded the plugin: `host_verified` remains false until real-host validation.

For an explicitly chosen, existing plugin-parent directory, preview installation:

```sh
node dist/cli/index.mjs setup --host cursor --artifact dist/cursor --install-root /absolute/path/to/plugin-parent --dry-run --json
```

Remove `--dry-run` only to perform installation. Setup refuses existing targets. Upgrade, repair and uninstall require recorded ownership. Transaction backups are retained outside the plugin-discovery directory; project policy, reports and caches are not deleted. `recover --host cursor --transaction PATH` handles supported interrupted operations, including fresh setup. Unknown old locks and ambiguous recovery state require review, not deletion.

The explicit artifact path above is for the development build in `dist/cli`. The installed CLI resolves its containing plugin artifact automatically; do not point it at an unrelated application's directory.

## In the application workspace

After a host installation is independently validated, ask Cursor to “check my changes”. The included commands are `check-changes`, `check-dependencies`, `check-agent-setup`, `recheck`, `show-report` and `doctor`. They use the application's workspace, not the plugin directory.

The packaged `mcp.json` gives the server Cursor's `${workspaceFolder}` value as `SECURITY_GATE_WORKSPACE`, and finds its own files through `${CURSOR_PLUGIN_ROOT}`. Cursor 3.32 starts some server processes without expanding `${workspaceFolder}`; for those, the server uses `WORKSPACE_FOLDER_PATHS`, which Cursor sets itself, but only when it names exactly one existing folder. With several folders open the server refuses rather than picking one. The resulting folder is the server's filesystem authority: the optional `workspaceRoot` argument exists for compatibility but must be an absolute path resolving to that same root (a symlink alias is accepted). It cannot select another repository. If the host does not supply a valid absolute workspace, workspace tools fail explicitly rather than falling back to the plugin directory or the server's current directory; `security_gate_status` remains available for diagnosis. A direct development launch must set the variable to the intended absolute application root.

The CLI can also be invoked by its absolute path from the application repository:

```sh
node /absolute/path/to/plugin/dist/cli/index.mjs check --scope changes
node /absolute/path/to/plugin/dist/cli/index.mjs recheck --run RUN_ID
node /absolute/path/to/plugin/dist/cli/index.mjs report --run RUN_ID --format html
```

Replace the placeholders. Report output is written to stdout; it does not rescan. Markdown, JSON and HTML include the same sanitized evidence. JSON keeps the v2 result fields and adds a `report` object with presentation/privacy metadata; stored runs remain unchanged.

The legacy root command is now `npm run report:export -- --workspace /absolute/path/to/application --run RUN_ID --format md`. It delegates to the same CLI renderer. `--run` is required; the old automatic scan, timestamped file write and locale switch are removed. Redirect stdout explicitly if you want a file. Report exit 0 means rendering succeeded, not that the recorded scan passed.

- `changes`: current bytes of tracked changes plus eligible untracked files.
- `staged`: exact Git index bytes, not unstaged working-tree edits.
- `workspace`: explicitly requested eligible workspace files.
- An empty scope never broadens and is not a pass. Recheck retains the original requested paths and configuration; new files need an explicitly new check.

Only `completed/pass` represents complete coverage with zero findings. `completed/findings` calls for review. `partial`, `failed`, `blocked`, `cancelled` and `not_run` remain inconclusive even with zero findings. A pass is not a security guarantee. Scan exits: 0 for pass, 1 for findings, 2 for inconclusive/failure. No automatic fixes, staging, dependency upgrades or suppression occur.

### Optional dependency audit

A check looks at your own code only. To also check declared dependencies for known advisories, ask for it explicitly:

- MCP: `security_gate_check` with `dependencies: true` and `networkAllowed: true`.
- Terminal: `security-gate check --dependencies --allow-network`.

The audit sends package names and versions to the advisory service (`registry.npmjs.org` for npm), so without network consent it returns `blocked` and sends nothing. Its result is returned separately as `dependency_audit`, stored as its own run, and never changes the code check's state or verdict: a code `pass` beside dependency `findings` is two results, not one. The terminal exit code is 1 if either has findings and 2 if either is incomplete.

Supported inputs: npm (`package-lock.json` v2/v3, including declared workspaces), Python (`requirements.txt` with exact pins, needs `pip-audit`) and Rust (`Cargo.lock`, needs `cargo-audit`). It reports advisories for declared dependencies only and does not assess reachability.

### Malicious-package check

The same request also returns `malicious_packages`, a third separate result with its own stored run. It checks every supported ecosystem found in the workspace:

| Ecosystem | Input read | Not supported (the result is `partial`, never a pass) |
|---|---|---|
| npm | `package-lock.json` v2 or v3, direct and transitive packages | Entries that are not exact registry packages; a `package.json` without a supported lockfile when another ecosystem is checked |
| Python (PyPI) | `requirements.txt` with exact pins only (`name==version`, comments and blank lines allowed). Only these direct pins are checked; the packages they pull in are not resolved | Ranges, unpinned names, includes (`-r`), URLs, options, hashes, markers and inline comments; a project with only `pyproject.toml`, `Pipfile`, `poetry.lock` or `uv.lock` |
| Rust (crates.io) | `Cargo.lock` `[[package]]` entries whose `source` is crates.io. Entries without a source (path and workspace crates) are the project's own code and are not counted | Git sources and other registries; a `Cargo.toml` without `Cargo.lock`; a malformed lock |

Unsupported lines and entries are named by line number in `errors`; their contents are not echoed. `scope.ecosystems` lists what was found and `scope.inputs` gives the file, requested and checked counts for each. Every finding carries its `ecosystem` and the `path` of the file that declares the package.

It combines three signals:

| Signal | Source | Reported as |
|---|---|---|
| Known malware | OSV `MAL-` records (OpenSSF malicious-packages) for the `npm`, `PyPI` and `crates.io` ecosystems, sent to `api.osv.dev` | A `CRITICAL` finding. Reports withdrawn by their source are listed under `signals.withdrawn_reports` and are not findings. |
| Recent release | Publish date from `api.deps.dev` (`npm`, `pypi` and `cargo` systems) | A signal, never a finding: versions published in the last 7 days are listed under `signals.recent_releases` (`min_age_days` changes the window, 1 to 90). |
| Suspicious code | GuardDog, opt-in with `guarddog: true` or `--guarddog` | A finding that needs review. A package also reported as malware is marked `corroborated`. |

GuardDog is Datadog's open-source scanner (Apache-2.0). Security Gate never installs it: install the exact pinned version yourself, for example `uv tool install guarddog==3.2.0`. Any other version, or none, runs no scan and leaves the result `partial`. It scans direct npm and PyPI dependencies only (up to 25 in total, within a time limit), downloads each from `registry.npmjs.org` or from `pypi.org` and `files.pythonhosted.org`, and reads the code inside GuardDog's own sandbox with a private home directory; packages are never installed or run. GuardDog has no Rust support: Rust packages get the known-malware and recent-release signals only, and the result says so in its limitations.

Read the result with these limits in mind: known-malware detection only covers packages someone already reported; GuardDog works by heuristics and flags legitimate build tools (in this repository it rates `esbuild` and `typescript` as suspicious because they spawn processes and download binaries); and none of the three signals shows that a package is safe.

### Agent-setup check

`agents: true` on `security_gate_check` (CLI: `--agents`, command: `check-agent-setup`) returns `agent_security`, another separate result with its own stored run. It reads files inside the workspace only, runs nothing, and needs no network:

| What is read | Reported as a finding |
|---|---|
| MCP configurations: `.cursor/mcp.json`, `mcp.json`, `.mcp.json`, `.vscode/mcp.json` | A server launched from a package with no fixed version; a download piped into a shell; a remote server over plain HTTP; a secret written inline in `env`, `headers` or the address (the value is never copied into the result) |
| Agent instruction files: `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursor/rules`, `rules/*.mdc`, `.claude`, `.agents`, `skills/**/SKILL.md` | Hidden characters (zero-width, direction overrides, Unicode tags); text that tells an agent to ignore its instructions, hide actions from the user, send secrets out, download and run something, or switch off safeguards. These are pattern matches labelled "needs review", never "malicious" |
| Agent permissions and hooks: `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/cli.json`, `hooks/hooks.json`, `.cursor/hooks.json` | Blanket approval of shell commands; approval of destructive or data-sending commands; permission checks switched off; every project MCP server enabled automatically; a hook that downloads and runs a script |

Pinned MCP packages are looked up in OSV malware reports only when `dependencies: true` and `networkAllowed: true` are also set (CLI: `--agents --dependencies --allow-network`); a hit is a `CRITICAL` `mcp-known-malware` finding. Packages without a fixed version cannot be looked up, because the version that will run is unknown.

Limits: agent settings in your home folder are not read; `not_run` means no agent file was found, which is not a pass; a clean result does not show the setup is safe.

The bundled ruleset and what each rule looks for are listed in [RULES.md](RULES.md).

The bundled secret rules read every selected text file, so with the bundled ruleset every selected text file is scanned and one the engine did not scan is a failure. (With a ruleset that has only language rules, files no rule applies to are counted as `not_applicable`, and a selection containing nothing the rules cover is `not_run`.)

## Privacy and optional operations

| Operation | Files and network | Current boundary |
| --- | --- | --- |
| Default check | Selected local files, temporary materialized copies, bundled rules; no configured remote-rule/network fallback | Results stored under ignored `.security-gate/runs/`; temporary source removed after the operation |
| Doctor | Private known-safe/known-vulnerable local fixtures, no project scan | Executable discovery alone is not readiness |
| Reports | Existing local run only | Recognized credentials, home paths, internal hostname patterns and raw environments redacted; arbitrary secrets may remain, so review before sharing |
| Dependency intelligence/auditors | Lockfile identities or auditor inputs; optional outbound service requests | Explicit network consent required; incomplete evidence cannot pass; reachability is not assessed |
| Optional vendor status | Bounded metadata and local version probes | No package import, installer, scan or container start; unavailable tools are reported without crashing |
| Shannon pentest (Tier 2, experimental) | Real exploits against a loopback target; repository source sent to the AI provider configured in Shannon; provider cost | Off by default. Requires project policy (`dynamic` and `external_ai`), no production signal, a matching one-time receipt and a verified pin of Shannon 3.6.1. A real run is not yet validated. See [Tier 2](TIER2_SHANNON.md) |
| DeepSec review (Tier 3, experimental) | The receipt's exact files sent to the named AI provider; provider cost | Off by default. Requires project policy (`external_ai`), a scaffold whose lockfile resolves DeepSec 2.3.16 with the reviewed hash, and a one-time receipt bound to the files' current contents. A real review is not yet validated. See [Tier 3](TIER3_DEEPSEC.md) |
| Scanner lab (experimental) | Docker pulls and builds pinned images; two idle containers with the workspace read-only | Off by default. Requires project policy (`lab`) and a one-time receipt bound to a hash of the Compose definition. Source checkout only. A real start is not yet validated. See [Lab](LAB.md) |

Local run records can contain sensitive project metadata. Report redaction does not rewrite those originals. Uninstall preserves local evidence; retention is currently user-managed. No telemetry is implemented. Rules and hooks are advisory, not host-independent enforcement.

Legacy `handbrake_scan` and `project_profile` now return matching structured output and JSON text under `schema_version: metadata-1`. Their verdict is always `unknown`: successfully reading metadata is not a security scan or permission to run dynamic tools. Unsafe, unreadable or malformed metadata produces a structured tool error instead of an empty successful profile. Stored-report read/render failures also return explicit tool errors without rescanning.

All 13 MCP tools now declare output schemas. The five compatibility tools (`deepsec_review`, `shannon_pentest`, `lab_bootstrap`, `llamafirewall_advisor`, `semgrep_scan`) use `legacy-1` for discovery, advisory output and pre-scan denial. `completed/unknown` on these metadata operations means the request was handled, not that the project passed a scan. Actual Semgrep results retain schema `2`, including coverage and verdict invariants. JSON text and structured output match. Recognized private paths and credential containers are redacted; callers must no longer assume `status.credentials` is an object—it is `[REDACTED]` at this transport boundary. Underlying local evidence is not rewritten.

`intel_refresh` returns schema `2` with explicit dependency evidence when available. `layer2_brief` keeps Markdown as its first text block and adds the same brief plus v2 evidence in structured output and a second JSON text block. It reads cached evidence without refreshing: an absent snapshot is `not_run/unknown`, stale evidence is `partial/unknown`, and unsafe or corrupt evidence is `failed/unknown`. The cache's original run ID is retained when present; a generated missing/error response ID does not identify a stored scan. `featureSummary` is limited to 2,000 characters, redacted and Markdown-escaped as user-provided context, not scan evidence. Input-schema violations are protocol errors; execution failures are structured tool errors.

Environment-file inspection accepts simple `KEY=value` declarations, optional `export`, comments and single/double quoted values. It does not evaluate shell expressions, interpolate values or implement the full dotenv language. Invalid declarations, reserved prototype keys, command expressions, invalid UTF-8, symlinks and files above 100,000 bytes are rejected; correct the file or review the unsupported syntax instead of treating the check as passed. Project profiling reads bounded local manifests as descriptive hints only; Python text matching is not TOML validation or dependency resolution.

## Verification versus release

`npm run check` runs process-policy lint, JavaScript syntax checks, non-strict JSDoc checking of every shipped Node runtime module, and mandatory tests; it rejects failures, cancellations, skips and TODOs. `npm run typecheck` uses pinned TypeScript and Node definitions to check the shared core, MCP server and smoke scripts, Cursor CLI, lifecycle tooling, build/release scripts, and hooks. `npm run typecheck:core` remains a faster focused shared-core check. This is not strict typing and does not type-check every test fixture, but it prevents unchecked production runtime code from entering the release gate. `npm run test:coverage` additionally enforces minimum line, branch and function coverage for the safety-critical execution, confinement, scope, Semgrep, result, intelligence, authorization, lifecycle and MCP contract modules. It rejects a missing or incomplete coverage report, a missing protected module and a metric below its recorded floor. This is a regression floor, not proof of exhaustive tests or absence of vulnerabilities.

`npm run verify:reproducible` builds twice and compares validated artifact manifests. `npm run verify:artifact` tests standalone packaging/lifecycle behavior using controlled fake engine fixtures, not a real Semgrep installation or Cursor session. Legacy smoke commands now run maintained offline contract tests; `smoke:intel` no longer contacts live feeds.

The CI workflow requests Node 22/24 on Linux/macOS, with no publish job. Adding that matrix does not prove it has passed remotely or establish supported operating systems. Real engine/host tests, Windows portability, manual accessibility/usability sessions, a fresh advisory check at release time, deeper nested-evidence contract validation, host-side Cursor validation of the trusted workspace-root configuration, optional-tool provenance and final release approval remain outstanding.

Doctor and MCP test clients share an SDK transport backed by the core executor. Tests cover early exit diagnostics, malformed protocol, bounded stderr and forced cleanup of a fixture server that ignores graceful termination. This is process-boundary evidence, not real-host validation. See the [latest legacy-boundary verification](refactor/legacy-boundaries-verification-2026-09-07.md).

For the subsequent output-contract batch, see [MCP contract verification](refactor/mcp-contract-verification-2026-09-07.md).

## Offline release inventory

After building and verifying the candidate, run `npm run release:evidence` from the source checkout. This uses the installed npm CLI with offline, ignore-scripts and lockfile-only options; it does not install dependencies or query advisory services. It includes development and optional/platform packages, so the inventory is broader than the code bundled into the plugin.

The command writes content-addressed SBOM and evidence JSON files under ignored `dist/release/`, outside the installable `dist/cursor/` allowlist. It checks locked component identities, integrity hashes, component-location coverage and graph references, then records the artifact/lockfile/manifest checksums, Git revision, dirty status and generator versions. npm's duplicate identity records are merged only when their metadata and dependency records agree; every package location remains represented. Random SBOM serial numbers and generation timestamps are omitted for repeatability. Modified existing evidence and symlinked output paths are rejected.

An exit code of 0 means these inventory checks completed—not that a release is approved. `release_approved` is always false. A dirty worktree remains dirty, and an observed artifact checksum is not proof that it was built from the recorded commit. Advisory review, build/source provenance, real engine/host validation and owner approval remain separate gates. The collector currently accepts npm's CycloneDX 1.5 output and applies repository-specific checks, not complete standards-schema or dependency-edge validation. Review package names, metadata and license information before sharing the SBOM. No generated inventory is published automatically.

See [release-evidence verification](refactor/release-evidence-verification-2026-09-07.md) for commands, hashes and remaining requirements.

The unexecuted [Cursor and real-engine release-validation protocol](refactor/cursor-release-validation-protocol.md) defines the manual evidence required before any Cursor support or release claim.
