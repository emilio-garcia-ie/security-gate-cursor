# Offline release-evidence verification — 2026-09-07

Working copy: `<local recovery copy>`. This batch adds part of the remaining release verification work. It does not close the Cursor release gate or reconcile the historical plan ledger.

## Verified defects and implementation

The actual command `npm sbom --sbom-format=cyclonedx --package-lock-only --offline --ignore-scripts` initially failed with `EINVALIDPURLTYPE`: the root package lacked a version. A RED test reproduced disagreement between root manifest, lockfile and plugin identity. Root and lock metadata now declare `0.4.0`; the build also checks root version consistency. No dependency version, resolution or integrity hash was changed.

Three additional tests initially failed because the release-evidence module did not exist; this is missing-feature evidence, not proof that all malformed cases reached a previous validator. Subsequent negative tests exercise the implemented validator with omitted/duplicate components, changed versions/purls, missing or altered hashes, dangling/missing graph records, unsafe paths, unsupported locks, failed commands and lock mutation.

Real npm output then exposed three `content-type@2.1.0` installation locations with repeated BOM references. A separate RED fixture reproduced that legitimate duplicate identity. Normalization now merges identical records while retaining all locations, and rejects ambiguous metadata or graph differences. SBOM serial number and timestamp are omitted; component/graph ordering and object keys are normalized.

`npm run release:evidence` now creates content-addressed JSON sidecars under `dist/release/`. It records checksum associations, generator versions and observed Git state without committing, cleaning, installing or approving anything. Existing changed evidence is never replaced. A partial interrupted write can leave an unreferenced SBOM, but an evidence record is written only after its SBOM. All I/O uses bounded confined reads and atomic writes; production subprocesses use the shared executor.

The existing CI workflow now invokes this collector after artifact verification. No upload or publishing step was added, and remote CI has not been observed running.

## Validation

Local toolchain: Node `v22.23.1`, npm `10.9.8`.

| Command | Result |
| --- | --- |
| `node --test packages/core/test/release-evidence.test.mjs` | 7 passed, zero failures/skips |
| `npm run check` | 198 passed, zero failures, cancellations, skips or TODOs |
| `npm --prefix mcp-server run smoke:all` | Passed; offline fixtures |
| `npm --prefix mcp-server run smoke:intel` | Passed; offline fixtures |
| `npm ls --all` | Exit 0; platform-specific optional esbuild packages absent on this Mac remain represented in the lockfile SBOM |
| `npm run verify:reproducible` | Two identical artifact-manifest hashes |
| `npm run verify:artifact` | Passed; isolated package/lifecycle tests use fake engines, not a real host install |
| `npm run release:evidence` twice | Both completed with identical SBOM/evidence paths and hashes; `release_approved=false`, `source.dirty=true` |
| `git fsck --full --no-reflogs` | Exit 0 |
| `git diff --check` | Preserved baseline whitespace only in `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15` |

Checks preceded this documentation-only update. The inventory covers 120 non-link lockfile locations, including the root, represented by 118 distinct component identities. Workspace symlink records are checked against their lockfile targets rather than counted as additional installed components.

| Evidence | SHA-256 |
| --- | --- |
| Cursor artifact manifest | `9408c75fdef82e1721d34cb018aa3bfdc6726bda84ed80b942d156ac90ceed55` |
| Root lockfile | `23afb5a342e6f2300b6a3278171ea2b3f9d077c1f30a941ed9e139a1ddcd9e3f` |
| Normalized SBOM | `437ce5b946ee912d7e3944c6e7c43b02cf8f6618621174691defdc26e29f4763` |
| Release evidence JSON | `b8c7dd5a16473186824f9376f5f557ae9ab3e043beb5f2bfda127666df7530b5` |

Generated files:

- `dist/release/sbom-437ce5b946ee912d7e3944c6e7c43b02cf8f6618621174691defdc26e29f4763.cdx.json`
- `dist/release/evidence-b8c7dd5a16473186824f9376f5f557ae9ab3e043beb5f2bfda127666df7530b5.json`

These sidecars are ignored local development evidence, not shipped plugin files or signed attestations. Same-environment repeatability is not cross-platform reproducibility. Integrity hashes are compared to the lockfile, not independently verified against downloaded tarballs in this batch. The package graph receives reference/coverage checks, not independent validation of every dependency edge. Complete CycloneDX schema conformance and an exact inventory of bundled code remain separate work.

## Still pending

No live advisory scan was run, and no advisory was accepted or waived. Release still needs advisory disposition, stronger source/build provenance, strict release gating, static type tooling, safety-branch thresholds, remaining nested-evidence/host-root checks, reviewed vendor/container integration, documentation/plan reconciliation, real Semgrep and Cursor validation, accessibility/usability evidence and owner approval. Vendor/lab actions remain disabled. Other hosts are outside this release scope.

Primary documentation checked on 2026-09-07: [npm lockfile format](https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json/) for locked identities/integrity, [npm SBOM](https://docs.npmjs.com/cli/v10/commands/npm-sbom/) for CycloneDX and lockfile-only generation, and [npm audit](https://docs.npmjs.com/cli/v10/commands/npm-audit/) to distinguish inventory generation from network-backed advisory checking. Those docs do not establish this project's release readiness.
