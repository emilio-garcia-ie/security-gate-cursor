# Safety coverage policy verification — 2026-09-07

Working copy: `<local recovery copy>`. This batch implements the planned safety-branch coverage gate. It does not establish a release candidate, resolve static type checking or grant host/workspace authority.

## Implementation

`scripts/coverage-policy.mjs` parses Node's textual coverage report and applies explicit line/branch/function floors to the core execution, authorization, path, storage, scope, Semgrep, workflow, results, runs, intelligence/cache, job and CLI lifecycle boundaries, plus relevant MCP contract/adapters. The policy is intentionally module-specific: aggregate coverage can be inflated by fixtures, generated code or unrelated files.

`npm run test:coverage` now fails if the report is absent/incomplete, a protected entry is absent or duplicated, or any metric falls below its floor. The full policy is executable source, not a prose target. CI already ran the coverage command; its comment now describes the remaining static JSDoc/type-checking gap accurately.

The initial full coverage invocation after enabling the gate had 199 passing tests but Node ended with `Could not report code coverage. SyntaxError: Unexpected end of JSON input`. The test runner therefore failed it as incomplete; no fallback, retry-in-code or ignored result was added. An isolated rerun produced a valid report and passed the policy.

## Tests

| Command | Result |
| --- | --- |
| `node --test packages/core/test/quality-runner.test.mjs` | 2 passed; covers missing report/module and metric regression |
| First `npm run test:coverage` | Failed honestly: Node coverage report was incomplete after 199 passing tests |
| Isolated `npm run test:coverage` | 199 passed; valid report and `Safety coverage policy passed.` |
| `npm run check` | 199 passed, zero failures, cancellations, skips or TODOs |

The gate's current floors are regression minima, selected from the valid baseline rather than rounded claims of complete coverage. It protects the code paths most responsible for scope, state, execution and lifecycle trust. It does not protect every source file and does not replace scenario testing, fuzzing, code review or a complete TypeScript/JSDoc checker.

## Remaining work

Node's built-in reporter emitted one transient/incomplete run locally; repeated clean CI observations are still required before treating the coverage mechanism itself as operationally reliable. Static type analysis, exact nested-evidence validation, advisory disposition, signed/provenance-linked release artifacts, real Semgrep and Cursor tests, accessibility/usability validation, vendor/container review and owner release approval remain pending. No external service, engine install, host installation, publication or vendor action occurred here.

### Workspace-authority follow-up

The subsequent workspace-authority boundary is included in the policy at line ≥90%, branch ≥90%, function ≥95%. Its recorded baseline was 91.49% line, 92.31% branch, and 100% function coverage. The server only accepts the canonical root configured by the host through `SECURITY_GATE_WORKSPACE`; tool-provided roots can only resolve to that same root. This is implementation and fixture evidence, not proof that every Cursor surface supplies the variable correctly; real-host validation remains required.
