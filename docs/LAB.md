# Optional scanner lab

The lab is two idle Docker containers, one with Semgrep and one with the
Crucible CLI. Each has the project mounted read-only, no added privileges, and
sits on a network with no outside access. It is a place to run those scanners
by hand, away from your machine. It is off until a project opts in, and every
start needs your approval in your own terminal.

> **Status: experimental.** The gating below is covered by automated tests that
> use a stand-in for `docker`. One real start, check and stop was run by hand on
> 2026-12-03 (macOS arm64, Docker 29.10.1, Compose 5.8.1): both containers ran,
> the workspace was read-only, no outside address or name could be reached, and
> Semgrep 1.176.1 and Crucible 0.18.3 ran inside them. Other systems are untested.

## What must be true before the lab starts

| Check | Who controls it |
| --- | --- |
| `.security-gate.json` sets `lab` to `true` | You, in the repository |
| A one-time receipt bound to a hash of `docker-compose.lab.yml` and the Crucible image recipe, at most 15 minutes old | You, in your terminal |

Editing the Compose file or the image recipe invalidates outstanding receipts.

## Use

1. Install and start Docker.
2. Opt the project in:

   ```json
   { "schema_version": 1, "advanced_actions": { "dynamic": false, "external_ai": false, "lab": true } }
   ```

3. Approve a start in your own terminal, from the project folder:

   ```bash
   security-gate authorize --kind lab
   ```

4. Ask the agent to start the lab with that `receipt_id`. It calls
   `lab_bootstrap` with `action: "start"`, which runs
   `docker compose up -d --build` on the lab file and returns a `run_id`.
5. Stop it with `action: "stop"`. Stopping needs the policy but no receipt.

## What starting does

- Pulls `semgrep/semgrep:1.176.1`, pinned by digest.
- Builds the Crucible image from a digest-pinned Python base and a
  hash-checked package list.
- Reaches Docker Hub and PyPI to do so. The receipt lists those hosts.

## Known limits

- The processes inside the containers run as root. All capabilities are dropped,
  new privileges are blocked and the root filesystem is read-only, but the
  containers do not use an unprivileged user.
- The tools keep their settings and logs in `/tmp` (`HOME=/tmp`), a 256 MB
  in-memory folder that is lost when the lab stops.
- The images are pinned for `linux/arm64` only (Apple Silicon and other arm64
  hosts).
- The lab runs only from a source checkout. The packaged plugin does not ship
  the Compose file.
- The start job is limited to 15 minutes.
- Starting the lab does not authorize a pentest or an AI review.
