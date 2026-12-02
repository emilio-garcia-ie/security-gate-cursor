# Real-engine and static-core verification — 2026-09-07

Working copy: `<local recovery copy>`.

## What was verified

- A private, throwaway Python virtual environment under `/private/tmp` supplied
  Semgrep `1.176.1`; no system package, project dependency, or host plugin was
  installed.
- The packaged CLI passed its engine-backed doctor check. The bundled safe
  fixture returned `pass`, the bundled vulnerable fixture returned `findings`,
  and the packaged MCP handshake passed. The doctor output deliberately kept
  `host_verified: false`.
- Semgrep now receives a private runtime directory for its settings, cache and
  log. It inherits only bounded `SSL_CERT_FILE`/`SSL_CERT_DIR` values needed
  for certificate trust; it does not inherit arbitrary parent environment
  variables. A unit test asserts both confinement and cleanup.
- `npm run typecheck` now checks every shipped Node runtime module using pinned
  TypeScript and Node definitions: the core, MCP server/adapters/smoke scripts,
  CLI/lifecycle code, build/release scripts, and hooks. It is included in
  `npm run check`; `typecheck:core` remains its focused faster subset.
- `npm run check` passed with 204 tests; `npm run verify:artifact` and
  `npm audit --json` also passed. The audit reported zero vulnerabilities.

## Commands and observed results

```sh
npm run build
# Cursor development candidate SHA-256:
# 710153ff5dac0d4f7e9632791581129e0e42d40b4f35c4e238fde045a41a0b15

SSL_CERT_FILE=/private/tmp/security-gate-semgrep-venv/lib/python3.14/site-packages/certifi/cacert.pem \
PATH=/private/tmp/security-gate-semgrep-venv/bin:$PATH \
node dist/cli/index.mjs doctor --artifact dist/cursor --json
# state=ready, engine_ready=true, mcp_verified=true, host_verified=false
# semgrep=1.176.1, safe=pass, vulnerable=findings

npm run verify:artifact
# PASS: isolated MCP and supervisor bundles, offline rules, network denial,
# unknown-job cancellation, and missing-engine failure (13 tools).
```

## Still not claimed

This is local engine and artifact evidence only. It does **not** establish
Cursor GUI loading, supported operating systems, accessibility with keyboard
or screen readers, usability outcomes, optional vendor/container provenance,
or release approval. Those require the manual protocol in
[`cursor-release-validation-protocol.md`](cursor-release-validation-protocol.md)
and remain release blockers.
