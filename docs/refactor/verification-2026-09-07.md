# Implementation verification — 2026-09-07

Repository: `<local recovery copy>`.
Runtime tested: Node v22.23.1 on the current macOS machine.

This is an execution evidence record, not release approval. The original corrupt
checkout and recovery archive were not edited. Existing unrelated user changes
remain in the worktree. No publishing, real host installation, live vulnerability
feed request, paid model request, or dynamic test was performed.

## Implemented and exercised

- Exact npm lock identities, explicit network consent, bounded OSV batches and
  pagination, full-record hydration for aliases, and ID/alias-only KEV matching.
- Schema-checked intelligence snapshots, stale/corrupt-state handling, immutable
  legacy cache import, and hash-bound rollback of generated imports only.
- Dependency-audit aggregation with validated npm/pip/RustSec fixture schemas,
  isolated auditor inputs, explicit network consent, and non-clean partial states.
- Policy/content-bound authorization receipts with confirmation, finite expiry,
  replay rejection, restrictive storage, and atomic single-use consumption.
  Vendor execution remains blocked; receipts are not a replacement for host
  approval or an OS security boundary against other same-user processes.
- Bounded subprocess cancellation escalation and shared result invariants.
- Semgrep now derives coverage from `paths.scanned`, rejects inconsistent exit
  evidence, handles malformed findings without crashing, preserves valid findings
  in partial runs, and refuses a pass with missing coverage or skipped rules.
- Scope preparation omissions contribute to requested/skipped coverage. A
  binary-only scope is partial, not falsely described as an empty selection.
- Built MCP output now includes the offline ruleset at `dist/rules/default.yml`.

## RED/GREEN evidence from the resumed run

`node --test packages/core/test/semgrep-coverage.test.mjs` initially produced
1 passing control and 9 failures. Failures included false passes for absent,
zero, and out-of-scope coverage; contradictory exits; a null-finding crash;
ignored skipped rules; incomplete coverage; and binary-only scope omissions.
After implementation, all 10 cases pass. The focused run including
`packages/core/test/core.test.mjs` passes all 19 tests.

The strengthened `node scripts/verify-bundle.mjs` initially failed with ENOENT
for `dist/rules/default.yml`. After including the asset in the build, it passes.
It copies only the MCP bundle and rules into a separate path with spaces and
non-ASCII characters, starts from an unrelated application directory, verifies
13 tools and matching structured/text responses, checks network-denied
intelligence, and verifies missing-engine failure without a pass verdict.
This is not a real-engine or actual Cursor installation test.

## Commands and observed results

| Command | Observed result |
| --- | --- |
| `git fsck --full --no-reflogs` | Exit 0, no integrity errors |
| `npm ls --all --parseable` | Exit 0 for the existing installed tree; not an advisory audit |
| `npm run check` | Exit 0; 75 tests passed, zero skipped/cancelled/failed |
| `npm run build` | Exit 0 on two successive builds |
| `node scripts/verify-bundle.mjs` | Exit 0 for isolated bundle contracts |
| `command -v semgrep` | Exit 1; real Semgrep is unavailable on PATH |
| `git diff --check` | Exit 2 only for preserved whitespace at `docs/CONFIGURATION_MAP.md:312` and `docs/FAQ.md:15` |

The command called `typecheck` currently invokes `node --check`: it verifies
syntax, not JSDoc/TypeScript types. The current lint rule prohibits `spawnSync`,
not every direct subprocess API. A green `check` therefore does not prove the
whole shared-execution or reproducible-foundation gate.

Two builds from the same dirty working tree produced matching SHA-256 values:

```text
5b5ad39e8732444abb096176e25405946d920a0a98b39294b0f76c4b4f8d87e9  dist/mcp/index.mjs
f88e06ef013a919c71ae112ce77644fad45e53f92773c4939ee6edea3c3d9d39  dist/rules/default.yml
```

This is a same-environment reproducibility check, not proof of a clean release
build, cross-OS equality, or an artifact allowlist/SBOM gate.

## Outstanding release constraints

- Managed jobs, real cancel behavior, and vendor/Compose authorization integration
  are unfinished. Advanced operations must remain blocked.
- Engine-backed doctor/setup, transactional upgrade/repair/uninstall, and real
  Cursor installation/usability evidence are unfinished. Version discovery alone
  must not be accepted as release readiness.
- Recheck currently reselects the scope rather than freezing the previous path
  set. Git rename/type/symlink edge coverage and filesystem race resistance still
  need work; the current tests do not establish the whole scope-safety gate.
- The previously reported high-severity dependency advisory has not been
  re-audited or resolved here. Live audit metadata egress was not authorized.
- Real Semgrep known-safe/known-vulnerable fixture execution is unavailable;
  default rule quality and actual engine compatibility remain unverified.
- Real type checking, stronger process-boundary lint, complete release CI,
  report accessibility/privacy review, and host validation remain outstanding.
- The checked-in plan ledger still needs reconciliation with the approved
  35-task completion plan. No release or phase gate is marked approved here.
- Node 24, Windows, Linux, and any non-Cursor host are not validated by this run.

## Primary format references inspected during implementation

Verification date: 2026-09-07. These references support parser expectations;
fixture tests do not establish live external-service compatibility.

- [OSV querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) and
  [full vulnerability records](https://google.github.io/osv.dev/get-v1-vulns/).
- [npm package-lock format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/)
  and [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/).
- [pip-audit implementation and CLI](https://github.com/pypa/pip-audit).
- [RustSec report implementation](https://github.com/rustsec/rustsec/blob/main/rustsec/src/report.rs).
- [Semgrep JSON output](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif).
