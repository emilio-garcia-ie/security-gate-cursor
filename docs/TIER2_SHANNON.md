# Tier 2: dynamic pentest with Shannon

Tier 2 runs [Shannon](https://github.com/KeygraphHQ/shannon), an AI pentester that
executes real exploits against a running copy of your app. It is off until a
project opts in, and every run needs your approval in your own terminal.

> **Status: experimental.** The gating below is covered by automated tests that
> use stand-ins for `npm` and `npx`. Security Gate has not validated a real
> Shannon run. Treat the first run as a trial.

## What must be true before a run starts

| Check | Who controls it |
| --- | --- |
| Target is `http://127.0.0.1:PORT` or `http://[::1]:PORT` (https also accepted) | The request |
| No production signal in the workspace environment files or process environment | `handbrake_scan` |
| `.security-gate.json` sets both `dynamic` and `external_ai` to `true` | You, in the repository |
| A one-time receipt for this exact target, at most 15 minutes old | You, in your terminal |
| The npm registry hash for Shannon 3.6.1 matches the pinned hash | Security Gate |

If any check fails, nothing runs. The agent cannot create a receipt:
`security-gate authorize` refuses to work without an interactive terminal.

## One-time setup

1. Install and start Docker, and use Node 22 or later.
2. Configure Shannon's AI provider yourself. Security Gate never sees the key:

   ```bash
   npx @keygraph/shannon@3.6.1 setup
   ```

3. Opt the project in by adding `.security-gate.json` at its root:

   ```json
   { "schema_version": 1, "advanced_actions": { "dynamic": true, "external_ai": true, "lab": false } }
   ```

## Each run

1. Start a disposable copy of your app on a loopback port.
2. Approve the run in your own terminal, from the project folder:

   ```bash
   security-gate authorize --kind dynamic --target http://127.0.0.1:3000 --disposable-target true
   ```

   Read the disclosure, type `AUTHORIZE`, and copy the `receipt_id`.
3. Ask the agent to run the pentest with that receipt. It calls `shannon_pentest`
   with `action: "pentest"`, `target_url` and `receipt_id`.
4. The tool starts Shannon and returns a `run_id` and a `shannon_workspace`. It
   does not wait for the pentest and never returns a pass or fail verdict.
5. A full run takes about 1 to 1.5 hours. Results are written to `.shannon/` in
   the project. Stop a run with `action: "stop"` and the `shannon_workspace`.

`dryRun: true` shows the exact command without spending the receipt.

## What you are agreeing to

- **Real exploits.** Shannon can create users, change or delete data, and leave
  artefacts in the target. Use a throwaway instance only.
- **Source leaves your machine.** Shannon sends repository source to the AI
  provider you configured. Security Gate cannot restrict which provider that is.
- **Cost.** The provider bills you for the run. Security Gate does not know or
  cap the amount.

## Known limits

- The Shannon CLI version and its tarball hash are pinned. Its own npm
  dependencies and the worker image `keygraph/shannon:3.6.1` are resolved by that
  release and are not pinned by digest.
- The worker runs in a container, so the target is passed to Shannon as
  `host.docker.internal` on the same port. Docker Desktop provides that name on
  macOS; other setups may need extra configuration.
- The start step is limited to 290 seconds. The first run also pulls the worker
  image and may time out; pull it beforehand with
  `docker pull keygraph/shannon:3.6.1`.
- Cancelling the start job does not stop a worker that already started. Use
  `action: "stop"`.
- The receipt is spent as soon as it is accepted. If a later step fails, issue a
  new one.
- Shannon is licensed AGPL-3.0. Security Gate does not bundle, copy or modify it: you install the pinned release yourself and Security Gate starts it as a separate program. On 2026-12-04 the owner accepted this arrangement for the public repository, which stays MIT. If you change Shannon itself or offer it to others as a service, AGPL obligations apply to you; some organisations do not allow AGPL tools at all. This is the project's reading, not legal advice.
