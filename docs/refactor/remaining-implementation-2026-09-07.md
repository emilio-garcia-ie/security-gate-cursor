# Remaining implementation progress — 2026-09-07

Working copy: `<local recovery copy>`.
This records an implementation batch, not completion of the Cursor release gate. Existing user changes, the original checkout and recovery archive were preserved. No real Cursor installation or vendor action was performed.

## Changes implemented

- **Cursor packaging/workflow:** added regression coverage for the new command layout, upgrade from the previous command-less artifact, preserved backup integrity, existing high-level tool names, explicit recheck scope and the non-probing session hint. The prior-turn command and artifact edits are now included in a verified build.
- **Onboarding:** removed the unconditional Semgrep probe and obsolete “setup not implemented” message. Dry-run works with no optional executables and does not imply readiness or installation.
- **Optional discovery:** shared bounded version probes treat missing executables as unavailable. Metadata reads refuse symlink escape and oversized files; report discovery is bounded and does not follow links. DeepSec, Shannon, lab and LlamaFirewall reject unsupported/active actions before probing or reading the workspace. Shannon classification uses the same literal-loopback validation as authorization. Floating install suggestions were removed from DeepSec and LlamaFirewall.
- **Legacy Semgrep:** reproduced and fixed a false-clean case in which a binary file was skipped during preparation but omitted from the final coverage. Path scans now use `checkWorkspace`, retain skipped scope evidence, and store normalized runs. This adapter accepts only the bundled ruleset and rejects extra arguments. Snippet limits count bytes. Missing-engine discovery does not crash.
- **MCP compatibility:** five legacy scanner/vendor interfaces now return matching structured and JSON text content, with `isError` and `unknown` for failures/denials. Their obsolete engine, Docker fallback, readiness and automatic-start descriptions were corrected. These transitional payloads are **not** a completed migration of every legacy tool to strict v2 output schemas.
- **Reports:** one sanitized view supplies Markdown, JSON and self-contained HTML, including scope/provenance evidence, next action and a validated recheck command. Format parity, injection escaping, recognized-private-data redaction and nonmutation of original records are tested. JSON adds a presentation `report` object. Redaction is best-effort, not a guarantee; originals can still contain sensitive metadata. Manual accessibility review remains outstanding.
- **Legacy report exporter:** a second false-zero path used an unresolved asynchronous scan result to produce a reassuring summary. The command is now a thin adapter to the stored-run CLI renderer. `--run` is mandatory; there is no implicit scan, report-file write or locale option. Rendering success is not a scan pass.
- **Smoke tests:** all six handwritten MCP smoke scripts now delegate to maintained offline contract tests through the SDK harness. The report smoke uses temporary fixtures, not the checkout. The production detector tests assert that absence of hints never authorizes dynamic work. `smoke:intel` is now explicitly offline. Previous versions of these scripts and the report exporter are preserved under `legacy-smoke-archive/`.
- **Quality automation:** test discovery no longer depends on shell glob expansion, and mandatory runs reject failures, cancellations, skipped tests, TODOs and missing summaries. Coverage now actually runs Node coverage instrumentation. Process lint rejects direct child-process imports outside the shared executor/controlled tests, synchronous process calls and handwritten protocol declarations in smoke scripts. The syntax-only check now says explicitly that it is not static type checking.
- **CI/reproducibility:** added a non-publishing, read-only-permission workflow requesting Node 22/24 on Linux/macOS. It runs locked install, package-tree checks, quality, smokes, repeated builds, standalone artifact checks and coverage. No remote CI run or OS support is claimed. `verify:reproducible` checks two validated same-environment artifact manifests.
- **Documentation:** `docs/CURRENT_WORKFLOW.md` explains the implemented development path, states, scope, lifecycle, privacy and limitations. README/setup point to it and explicitly label unreconciled historical instructions.

## Test evidence

| Check | Observed result |
| --- | --- |
| Initial onboarding/optional discovery regressions | 7 failures, 3 controls passing before fixes; all 10 pass afterward |
| Legacy Semgrep regressions | Both failed before fixes, including a reproduced `completed` result with skipped content; both pass afterward |
| Report parity/privacy regressions | 8 failed before implementation; all pass afterward |
| Legacy report exporter regression | Failed because an omitted run ID still returned success; passes after replacing the exporter |
| `npm run check` | Final rerun: **173 passed**, zero failed, cancelled, skipped or TODO |
| `npm run test:coverage` | Final instrumented run: **173 passed**, zero failed/skipped; coverage report generated. Aggregate coverage includes fixtures and is not a safety-branch threshold gate |
| `node --test packages/core/test/jobs.test.mjs` | 10 passed after fixing the fixture race described below |
| `npm --prefix mcp-server run smoke:all` | Pass; maintained offline contracts, including isolated report export |
| `npm --prefix mcp-server run smoke:intel` | Pass; local intelligence fixtures only |
| `npm run verify:reproducible` | Two builds match the manifest checksum below |
| `npm run verify:artifact` | Pass: isolated MCP/supervisor and standalone setup/doctor/repair/upgrade/uninstall checks |
| Actual `doctor --json` | Exit 2: MCP verified, engine unavailable, `installed_not_ready`, host unverified |
| Git integrity | `git fsck --full --no-reflogs`: exit 0 |
| Whitespace check | Only preserved baseline findings in `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15` |
| Workflow syntax | Parsed locally with Ruby YAML; read-only permissions checked. Not GitHub-native or remote execution validation |

```text
0b8530e729aa3d5f10be1434343b45e16f238dc99b4c90ed2eea8f8b002cb1f6  dist/cursor/artifact.json
```

One concurrent full run failed 172/173: the owner-SIGKILL test parsed `vendor-pids.json` during the fixture's non-atomic write. Both fixture handoff files now use atomic writes, and the owner identity read waits for publication. The strict corruption assertions were not relaxed. The focused job suite and full rerun passed. This identifies the observed fixture race; it does not prove that all timing-related defects are eliminated.

The first report smoke invocation attempted to write a report in the recovered checkout and was denied by filesystem permissions. It was not rerun with broader permissions to permit that write; the exporter and smoke were changed to use explicit stored runs and private test directories.

## Still unfinished — do not mark the whole plan complete

1. Wire actual DeepSec/Shannon operations to receipts and managed jobs only after pinned vendor contracts, exact disclosure/network boundaries and approved integration tests exist. Lab receipts/Compose policy and immutable container provenance are also unfinished. Mutations remain disabled.
2. Complete the shared safety audit of remaining legacy filesystem/profile/handbrake paths and strict result/output schemas for every public legacy tool. The SDK harness still needs the full planned diagnostic, output-bound and adversarial-cleanup matrix.
3. Add genuine JSDoc/static type checking, enforced safety-branch coverage thresholds, the remaining release metadata/SBOM and plan validation pipeline. Reconcile the old plan ledger using verified evidence, not blanket completed statuses.
4. Complete the documentation migration and validate every public quickstart. The legacy text was preserved and labeled, not silently treated as current. Finish report privacy policy/configuration and manual accessibility review.
5. Re-query and disposition dependency advisories; no live npm audit, forced upgrade or risk waiver was performed in this batch.
6. Execute clean-install and remote CI matrix checks, Windows portability tests, real Semgrep tests and actual Cursor installation/lifecycle sessions. Fixtures and a configured matrix are not support evidence.
7. Complete representative-user sessions and the owner-approved release decision for the exact candidate artifact. No marketplace/registry publishing or non-Cursor host work is authorized by these verification results.

## Primary references used

Action pins were verified on 2026-09-07 against upstream release commits: [checkout v4.2.2](https://github.com/actions/checkout/commit/11bd71901bbe5b1630ceea73d27597364c9af683) and [setup-node v4.4.0](https://github.com/actions/setup-node/commit/49933ea5288caeca8642d1e84afbd3f7d6820020). These links establish identity, not freedom from vulnerabilities or successful execution in this repository.
