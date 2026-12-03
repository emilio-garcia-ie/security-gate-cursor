---
name: security-gate
description: Check changed code locally with Security Gate, explain findings and coverage, render stored reports, and recheck a reviewed fix.
---

# Check, understand, review, recheck

Use the host-configured application workspace, never the plugin installation directory. The optional `workspaceRoot` argument is only a compatibility selector: it must be an absolute path resolving to that same host workspace. If the host does not identify an application root, explain that workspace operations are unavailable rather than selecting a path supplied by the user or model.

1. For “check my changes”, call `security_gate_check` with `scope: "changes"`. Use `staged` or `workspace` only when the user requests that scope. An empty scope is not a pass; never broaden it automatically. The check covers code only. Add `dependencies: true` only when the user asks about dependencies, and `networkAllowed: true` only after the user agrees that package names and versions go to the advisory service; report `dependency_audit` and `malicious_packages` as separate results and never fold them into the code verdict. In `malicious_packages`, a `known_malware` finding is serious and should be raised first; `signals.recent_releases` are versions to review, not findings; add `guarddog: true` only when the user asks for the deeper scan and has installed the pinned GuardDog themselves, and present its hits as heuristic results that need review, not as proof of malware. Add `agents: true` only when the user asks about their AI-agent setup (MCP servers, agent rules or permissions); report `agent_security` as its own result and present instruction-file hits as text to review, not proof of an attack.
2. Explain the returned state and verdict separately. Show coverage and omissions before discussing findings. A partial, failed, blocked, cancelled or not-run result is inconclusive, even if it contains zero findings. A pass covers only the selected bytes and enabled rules; it is not a guarantee of security.
3. Explain findings from their rule IDs, locations and evidence. Let the user review proposed changes. Do not apply fixes, stage files, upgrade dependencies or suppress findings unless separately requested.
4. Recheck with `security_gate_check` using `recheck_of: "<run-id>"`, omitting `scope`. Report configuration/scope changes honestly; do not replace a blocked recheck with a broader scan.
5. For a report, call `security_gate_report` with `run_id` and `format: "md" | "json" | "html"`. Rendering a stored run must not trigger a new scan.

If readiness is uncertain, `security_gate_status` is read-only by default. An explicit doctor request may set `probe: true` to run bounded local engine fixtures, not project scans. Never install software or change host configuration to hide a readiness failure.

The default workflow is local static analysis with bundled rules. Network intelligence is optional and requires explicit consent; it reports exact npm lockfile versions and does not assess reachability. The experimental Shannon pentest (`docs/TIER2_SHANNON.md`), DeepSec review (`docs/TIER3_DEEPSEC.md`) and scanner lab (`docs/LAB.md`) run only when the project policy opts in and the user supplies a one-time receipt they issued in their own terminal; never create a receipt or edit the policy yourself. None of them returns a security verdict. Absence of production warnings is not authorization. Rules and hooks are advisory, not universal enforcement.
