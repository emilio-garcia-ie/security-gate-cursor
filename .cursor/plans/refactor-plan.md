---
name: Security Gate v0.4 — Trustworthy Local Security Workflow
overview: Repair the recovered repository baseline, eliminate false-clean results, establish one shared local core, and ship evidence-backed host packages in the approved order.
todos:
  - id: R00
    content: Preserve user work and recover a healthy Git repository
    status: completed
  - id: R01
    content: Capture the verified repository and public-contract baseline
    status: pending
  - id: R02
    content: Record architecture schemas and compatibility decisions
    status: pending
  - id: G00
    content: Approve the recovery and architecture gate
    status: pending
  - id: F01
    content: Normalize runtime packages versions and lockfiles
    status: pending
  - id: F02
    content: Replace the opaque smoke-test harness
    status: pending
  - id: F03
    content: Establish continuous quality checks
    status: pending
  - id: G01
    content: Approve the reproducible foundation gate
    status: pending
  - id: E01
    content: Add RED tests for execution and workspace boundaries
    status: pending
  - id: E02
    content: Implement the shared execution and path-safety core
    status: pending
  - id: S01
    content: Add RED tests for trustworthy Semgrep states
    status: pending
  - id: S02
    content: Implement the trustworthy Semgrep adapter
    status: pending
  - id: S03
    content: Add RED tests for changes staged and workspace scopes
    status: pending
  - id: S04
    content: Implement exact Git scope materialization
    status: pending
  - id: I01
    content: Add RED tests for dependency identity and coverage
    status: pending
  - id: I02
    content: Implement exact-version OSV and KEV intelligence
    status: pending
  - id: I03
    content: Migrate intelligence caches without data loss
    status: pending
  - id: A01
    content: Add RED tests for the dependency-audit CLI
    status: pending
  - id: A02
    content: Rebuild the dependency-audit CLI
    status: pending
  - id: G02
    content: Approve the trustworthy static-core gate
    status: pending
  - id: X01
    content: Add RED tests for advanced-action authorization
    status: pending
  - id: X02
    content: Implement authorization receipts and cancellable jobs
    status: pending
  - id: X03
    content: Migrate optional vendor integrations behind the safety boundary
    status: pending
  - id: X04
    content: Harden containers and external tool provenance
    status: pending
  - id: G03
    content: Approve the optional-tools safety gate
    status: pending
  - id: P01
    content: Add RED tests for normalized results and MCP contracts
    status: pending
  - id: P02
    content: Implement normalized run storage and MCP interfaces
    status: pending
  - id: P03
    content: Add RED tests for report parity privacy and accessibility
    status: pending
  - id: P04
    content: Implement Markdown JSON and HTML reports
    status: pending
  - id: U01
    content: Add RED tests for the guided check and recheck journey
    status: pending
  - id: U02
    content: Implement the guided CLI and high-level workflow
    status: pending
  - id: U03
    content: Simplify Cursor commands skills rules and hooks
    status: pending
  - id: G04
    content: Approve the product-workflow gate
    status: pending
  - id: K01
    content: Add RED tests for relocatable Cursor packaging
    status: pending
  - id: K02
    content: Build the deterministic Cursor distribution
    status: pending
  - id: K03
    content: Add RED tests for setup upgrade and uninstall
    status: pending
  - id: K04
    content: Implement safe installation and lifecycle commands
    status: pending
  - id: D01
    content: Rewrite product onboarding privacy and troubleshooting documentation
    status: pending
  - id: C01
    content: Build the release verification pipeline
    status: pending
  - id: Q01
    content: Validate Cursor installation usability and supported systems
    status: pending
  - id: G05
    content: Approve the Cursor v0.4 release candidate
    status: pending
  - id: H01
    content: Package the Claude Code beta
    status: pending
  - id: Q02
    content: Validate the Claude Code beta
    status: pending
  - id: H02
    content: Package the Codex desktop and CLI beta
    status: pending
  - id: Q03
    content: Validate and differentiate the Codex beta
    status: pending
  - id: G06
    content: Approve the cross-host beta gate
    status: pending
  - id: H03
    content: Package the Antigravity pilot
    status: pending
  - id: Q04
    content: Validate the Antigravity pilot
    status: pending
  - id: G07
    content: Make the evidence-based expansion decision
    status: pending
isProject: false
---

# Security Gate v0.4 — implementation ledger

This plan supersedes the historical 24-task plan. It preserves the original phase order: recovery → foundation → trustworthy static core → optional-tool safety → product workflow → Cursor distribution → cross-host beta → Antigravity pilot. Cursor remains the only stable target until its release gate passes. The shared core is host-neutral; plugins distribute workflow and MCP exposes execution. State and finding count are separate, and only complete, covered execution can pass.

The recovery evidence is in `docs/refactor/baseline.md`. The original checkout and archive remain untouched. Volatile host and vendor documentation must be revalidated immediately before packaging or release.

## Critical Review

- Corrupt Git objects made the original checkout unsafe for diffs; the recovered copy is the only implementation workspace.
- A scanner error, malformed JSON, empty coverage, or empty scope must never be displayed as a clean scan.
- Staged scope must materialize Git index blobs, not read the working tree.
- OSV identity is limited to `id` and `aliases`; `related` identifiers are context only.
- Dynamic, container, registry, and external-AI actions are default-deny and require explicit policy plus a bounded local receipt.
- Cursor packaging must resolve execution from the installed plugin root, not the opened repository.

## Phase Order

Recovery and decisions → reproducible foundation → trustworthy static core → optional-tool safety → results and product workflow → Cursor distribution and release → Claude/Codex beta → Antigravity pilot → evidence-based expansion decision.

## Whole-System DoD

1. The recovered repository passes integrity, clean-install, quality, plan-validation, and reproducible-build checks.
2. Any incomplete, unavailable, failed, cancelled, blocked, malformed, or zero-coverage check has an unknown verdict rather than a pass.
3. Scope, reports, CLI, MCP structured output, privacy disclosures, and supported-host claims are all backed by the same stored evidence.
4. No user change, legacy cache, report, policy file, or unrelated host configuration is lost during migration or lifecycle operations.

### R00 — Preserve user work and recover a healthy Git repository

**Requires:** None

**Outcome:** The preserve user work and recover a healthy git repository deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Preserve user work and recover a healthy Git repository is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### R01 — Capture the verified repository and public-contract baseline

**Requires:** R00

**Outcome:** The capture the verified repository and public-contract baseline deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Capture the verified repository and public-contract baseline is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### R02 — Record architecture schemas and compatibility decisions

**Requires:** R01

**Outcome:** The record architecture schemas and compatibility decisions deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Record architecture schemas and compatibility decisions is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G00 — Approve the recovery and architecture gate

**Requires:** R00, R01, R02

**Outcome:** The approve the recovery and architecture gate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the recovery and architecture gate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### F01 — Normalize runtime packages versions and lockfiles

**Requires:** G00

**Outcome:** The normalize runtime packages versions and lockfiles deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Normalize runtime packages versions and lockfiles is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### F02 — Replace the opaque smoke-test harness

**Requires:** F01

**Outcome:** The replace the opaque smoke-test harness deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Replace the opaque smoke-test harness is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### F03 — Establish continuous quality checks

**Requires:** F02

**Outcome:** The establish continuous quality checks deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Establish continuous quality checks is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G01 — Approve the reproducible foundation gate

**Requires:** F01, F02, F03

**Outcome:** The approve the reproducible foundation gate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the reproducible foundation gate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### E01 — Add RED tests for execution and workspace boundaries

**Requires:** G01

**Outcome:** The add red tests for execution and workspace boundaries deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for execution and workspace boundaries is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### E02 — Implement the shared execution and path-safety core

**Requires:** E01

**Outcome:** The implement the shared execution and path-safety core deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement the shared execution and path-safety core is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### S01 — Add RED tests for trustworthy Semgrep states

**Requires:** E02

**Outcome:** The add red tests for trustworthy semgrep states deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for trustworthy Semgrep states is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### S02 — Implement the trustworthy Semgrep adapter

**Requires:** S01

**Outcome:** The implement the trustworthy semgrep adapter deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement the trustworthy Semgrep adapter is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### S03 — Add RED tests for changes staged and workspace scopes

**Requires:** E02

**Outcome:** The add red tests for changes staged and workspace scopes deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for changes staged and workspace scopes is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### S04 — Implement exact Git scope materialization

**Requires:** S02, S03

**Outcome:** The implement exact git scope materialization deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement exact Git scope materialization is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### I01 — Add RED tests for dependency identity and coverage

**Requires:** E02

**Outcome:** The add red tests for dependency identity and coverage deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for dependency identity and coverage is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### I02 — Implement exact-version OSV and KEV intelligence

**Requires:** I01

**Outcome:** The implement exact-version osv and kev intelligence deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement exact-version OSV and KEV intelligence is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### I03 — Migrate intelligence caches without data loss

**Requires:** I02

**Outcome:** The migrate intelligence caches without data loss deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Migrate intelligence caches without data loss is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### A01 — Add RED tests for the dependency-audit CLI

**Requires:** R01, E02

**Outcome:** The add red tests for the dependency-audit cli deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for the dependency-audit CLI is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### A02 — Rebuild the dependency-audit CLI

**Requires:** A01, I02

**Outcome:** The rebuild the dependency-audit cli deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Rebuild the dependency-audit CLI is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G02 — Approve the trustworthy static-core gate

**Requires:** E02, S02, S04, I03, A02

**Outcome:** The approve the trustworthy static-core gate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the trustworthy static-core gate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### X01 — Add RED tests for advanced-action authorization

**Requires:** G02

**Outcome:** The add red tests for advanced-action authorization deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for advanced-action authorization is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### X02 — Implement authorization receipts and cancellable jobs

**Requires:** X01

**Outcome:** The implement authorization receipts and cancellable jobs deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement authorization receipts and cancellable jobs is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### X03 — Migrate optional vendor integrations behind the safety boundary

**Requires:** X02

**Outcome:** The migrate optional vendor integrations behind the safety boundary deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Migrate optional vendor integrations behind the safety boundary is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### X04 — Harden containers and external tool provenance

**Requires:** X03

**Outcome:** The harden containers and external tool provenance deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Harden containers and external tool provenance is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G03 — Approve the optional-tools safety gate

**Requires:** X01, X02, X03, X04

**Outcome:** The approve the optional-tools safety gate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the optional-tools safety gate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### P01 — Add RED tests for normalized results and MCP contracts

**Requires:** G02, G03

**Outcome:** The add red tests for normalized results and mcp contracts deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for normalized results and MCP contracts is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### P02 — Implement normalized run storage and MCP interfaces

**Requires:** P01

**Outcome:** The implement normalized run storage and mcp interfaces deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement normalized run storage and MCP interfaces is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### P03 — Add RED tests for report parity privacy and accessibility

**Requires:** P02

**Outcome:** The add red tests for report parity privacy and accessibility deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for report parity privacy and accessibility is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### P04 — Implement Markdown JSON and HTML reports

**Requires:** P03

**Outcome:** The implement markdown json and html reports deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement Markdown JSON and HTML reports is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### U01 — Add RED tests for the guided check and recheck journey

**Requires:** P02, P04

**Outcome:** The add red tests for the guided check and recheck journey deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for the guided check and recheck journey is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### U02 — Implement the guided CLI and high-level workflow

**Requires:** U01

**Outcome:** The implement the guided cli and high-level workflow deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement the guided CLI and high-level workflow is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### U03 — Simplify Cursor commands skills rules and hooks

**Requires:** U02

**Outcome:** The simplify cursor commands skills rules and hooks deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Simplify Cursor commands skills rules and hooks is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G04 — Approve the product-workflow gate

**Requires:** P02, P04, U02, U03

**Outcome:** The approve the product-workflow gate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the product-workflow gate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### K01 — Add RED tests for relocatable Cursor packaging

**Requires:** G04

**Outcome:** The add red tests for relocatable cursor packaging deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for relocatable Cursor packaging is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### K02 — Build the deterministic Cursor distribution

**Requires:** K01

**Outcome:** The build the deterministic cursor distribution deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Build the deterministic Cursor distribution is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### K03 — Add RED tests for setup upgrade and uninstall

**Requires:** K02

**Outcome:** The add red tests for setup upgrade and uninstall deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Add RED tests for setup upgrade and uninstall is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### K04 — Implement safe installation and lifecycle commands

**Requires:** K03

**Outcome:** The implement safe installation and lifecycle commands deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Implement safe installation and lifecycle commands is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### D01 — Rewrite product onboarding privacy and troubleshooting documentation

**Requires:** K04, U03

**Outcome:** The rewrite product onboarding privacy and troubleshooting documentation deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Rewrite product onboarding privacy and troubleshooting documentation is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### C01 — Build the release verification pipeline

**Requires:** F03, K02, D01

**Outcome:** The build the release verification pipeline deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Build the release verification pipeline is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### Q01 — Validate Cursor installation usability and supported systems

**Requires:** K04, D01, C01

**Outcome:** The validate cursor installation usability and supported systems deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Validate Cursor installation usability and supported systems is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G05 — Approve the Cursor v0.4 release candidate

**Requires:** Q01

**Outcome:** The approve the cursor v0.4 release candidate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the Cursor v0.4 release candidate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### H01 — Package the Claude Code beta

**Requires:** G05

**Outcome:** The package the claude code beta deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Package the Claude Code beta is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### Q02 — Validate the Claude Code beta

**Requires:** H01

**Outcome:** The validate the claude code beta deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Validate the Claude Code beta is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### H02 — Package the Codex desktop and CLI beta

**Requires:** G05

**Outcome:** The package the codex desktop and cli beta deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Package the Codex desktop and CLI beta is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### Q03 — Validate and differentiate the Codex beta

**Requires:** H02

**Outcome:** The validate and differentiate the codex beta deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Validate and differentiate the Codex beta is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G06 — Approve the cross-host beta gate

**Requires:** Q02, Q03

**Outcome:** The approve the cross-host beta gate deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Approve the cross-host beta gate is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### H03 — Package the Antigravity pilot

**Requires:** G06

**Outcome:** The package the antigravity pilot deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Package the Antigravity pilot is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### Q04 — Validate the Antigravity pilot

**Requires:** H03

**Outcome:** The validate the antigravity pilot deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Validate the Antigravity pilot is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.

### G07 — Make the evidence-based expansion decision

**Requires:** Q04

**Outcome:** The make the evidence-based expansion decision deliverable is implemented or independently evaluated without weakening the local-first security contract.

**Evidence:** Versioned source, deterministic fixtures, command output, and the recovery/contract records linked from this plan.

**Steps:**

1. Inspect the relevant current behavior and preserve any pre-existing user work before changing it.
2. Implement the smallest shared-core or thin-host change that satisfies the locked contract, then record the evidence.

**Required test:** A deterministic offline test or a documented manual-host protocol appropriate to this task.

**DoD tests:**

1. The required test passes and demonstrates the stated outcome rather than an unavailable-tool fallback.
2. A failure or incomplete-input fixture produces an explicit non-clean state, diagnostic, or release block.

**Expected result:** Make the evidence-based expansion decision is evidence-backed, reversible where it changes state, and compatible with the v0.4 result model.

**Task DoD:** Every claimed behavior has an executable test or a recorded external-host validation result.

**Stop:** Stop and record a blocker if this task would overwrite user data, require undeclared network access, authorize a sensitive action without a receipt, or claim support for an untested host.
