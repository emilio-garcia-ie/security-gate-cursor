# MCP SDK dependency-advisory resolution — 2026-09-07

Working copy: `<local recovery copy>`.

## Finding

A live `npm audit --json` reported one direct high-severity dependency vulnerability in `@modelcontextprotocol/sdk` 1.12.0. npm identified 1.30.0 as the available non-major remediation. The report referenced GHSA-345p-7cg4-v4c7, GHSA-w48q-cv73-mx4w, and GHSA-8r9q-7v3j-jr4g.

## Change

Both direct workspace dependencies were pinned from `1.12.0` to `1.30.0`:

- `mcp-server/package.json`
- `packages/cli/package.json`

`package-lock.json` was regenerated with npm using `--save-exact --ignore-scripts --no-audit --no-fund`. No force update, major update, or automatic audit fix was used.

## Verification

| Command | Result |
| --- | --- |
| `npm run check` | 203 passed; zero failures, cancellations, skips, or TODOs. |
| `npm run build && npm run verify:artifact` | Passed; isolated MCP, lifecycle, missing-engine, network-denial, and package checks passed. |
| `npm audit --json` | 0 vulnerabilities: 0 high, 0 critical. |

The SDK changed the client-side representation of JSON-RPC input-validation errors: the test client now receives an MCP `isError` result instead of a rejected promise. The contract test was updated to require that explicit protocol error, no structured scan result, and no silent input truncation.

## Limitations

This resolves the advisory visible to npm on the verification date. Re-run a live advisory check immediately before any release; it does not establish publisher authenticity, real Semgrep compatibility, Cursor host behavior, or release approval.
