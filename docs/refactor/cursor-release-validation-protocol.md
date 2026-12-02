# Cursor and real-engine release-validation protocol

Status: unexecuted protocol. Completing this document requires a human-controlled Cursor environment and a real Semgrep installation. It is not evidence of support by itself.

## Preconditions

1. Build the candidate from a clean locked install with Node 22 or 24, then record the artifact checksum from `npm run build`.
2. Run `npm run check`, `npm run test:coverage`, `npm run verify:reproducible`, `npm run verify:artifact`, `npm run release:evidence`, and `npm audit --json`; retain complete outputs.
3. Install a supported Semgrep executable by an explicitly chosen administrator action. Record `semgrep --version`, its installation source, checksum/package version when available, and operating-system version. Do not use an unreviewed Docker pull as a substitute.
4. Use disposable application repositories and a disposable Cursor profile/configuration location. Do not point setup, upgrade, repair, or uninstall at an existing personal plugin directory during validation.
5. Confirm the tested Cursor account permits local plugin imports before interpreting a missing local plugin as a packaging failure. Cursor documents this policy under **Allow Local Plugin Imports**; Enterprise administrators control it and it is off by default on Enterprise. Record the policy state as a matrix prerequisite, not as an application result.

## Real-engine self-check

1. From the candidate CLI, run `doctor --artifact dist/cursor --json` with the real Semgrep executable on `PATH`.
2. Require `state=ready`, `mcp_verified=true`, `engine_ready=true`, `self_check.safe=pass`, and `self_check.vulnerable=findings`.
3. Record the artifact checksum, ruleset hash, Semgrep version, Node version, operating system, command output, and timestamp.
4. Repeat with Semgrep deliberately unavailable; require `installed_not_ready` and exit code 2. It must not report ready from executable discovery alone.

## Cursor installation matrix

For every operating system proposed for support, record Cursor version, OS version, CPU architecture, Node version, Semgrep version, and the exact installation flow.

1. Copy the candidate (not a symlink) into the documented local-plugin directory, `~/.cursor/plugins/local/security-gate`, for a disposable Cursor profile whose path contains spaces and non-ASCII characters. Restart Cursor or run **Developer: Reload Window**, then verify local-plugin imports are permitted. Run lifecycle setup only after a dry run identifies the exact target.
2. Open an unrelated application repository with spaces and non-ASCII characters in its path. Confirm the plugin MCP starts from `${PLUGIN_ROOT}/dist/mcp/index.mjs`.
3. Confirm the host supplies `SECURITY_GATE_WORKSPACE` from `${workspaceFolder}`. Call `project_profile` with no workspace argument, with the exact root, with a symlink alias, and with a different repository. The alias must work; the other repository must fail without revealing its path or reading its files.
4. Run the `check-changes` command through a known-finding fixture, review the evidence, deliberately correct the fixture, then run `recheck`. Confirm recheck retains its recorded scope/configuration and reads current bytes.
5. Exercise a clean fixture, an empty scope, missing engine, malformed engine output, and partial/blocked outcomes. Only the complete clean fixture may display `completed/pass`.
6. Render Markdown, JSON, and HTML reports for every result state. Compare state, verdict, scope, coverage, limitations, and recheck command; inspect HTML with keyboard-only navigation and a screen reader. The automated HTML contract checks landmarks, language, heading order, summary semantics, focus styling, and unsafe focus behavior; it is not a substitute for this manual assistive-technology check.
7. Run upgrade with a newer disposable candidate, inject an interrupted upgrade, run repair, then uninstall. Verify project `.security-gate.json`, run records, reports, and caches are retained; verify unrelated targets are refused.

## Formative usability sessions

Recruit five participants: three AI-assisted developers without security specialization, one maintainer, and one security practitioner. Do not give live assistance except to prevent unsafe action.

1. Ask each participant to install the candidate in a disposable environment and complete check → understand → review fix → recheck.
2. Record time to first result, prompts needing clarification, installation failure, state comprehension, whether network/external AI was used, and whether authorization was understood.
3. The minimum planned threshold is four of five participants completing their first check without live help in ten minutes, and all five distinguishing pass from partial/failed plus identifying network/external-AI use.
4. Treat this as formative usability evidence only. It does not establish demand, compliance, security, or cross-host support.

## Stop conditions and evidence package

Stop validation and do not release for a false-clean result, unauthorized network/dynamic action, source/configuration loss, unrecoverable installation, workspace escape, or report/privacy leak.

For each matrix row retain: candidate checksum, commands and outputs, environment versions, screenshots or exported host logs where permitted, user-study notes without personal data, failures, and a support decision. Support claims must include only operating-system and Cursor surfaces that completed the full protocol.
