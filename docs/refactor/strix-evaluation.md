# Strix as a Tier 2 replacement for Shannon — evaluation, 2026-12-04

Research only. Nothing was installed or run, and the Tier 2 code is unchanged.
Sources: the Strix repository at commit `7995bcf` (2026-12-03), its `docs/`
folder, the PyPI metadata for `strix-agent`, and the GitHub release `v1.8.0`
(2026-11-30). Statements about Strix's behaviour come from reading its source
and docs, not from a run. As the DeepSec runs showed, a vendor agent can do more
than its docs say, so every confinement claim below needs checking in a real
run before anyone relies on it.

## Summary

Strix can sit behind the same five Tier 2 gates as Shannon, and its licence
removes the AGPL question. The gates themselves are Security Gate's code and do
not depend on the vendor. What changes is the work inside the gate: Strix
writes to the source folder it is given, sends usage data to its makers by
default, and keeps the agent on target only through its prompt. Security Gate
would have to stage a copy of the source, set Strix's opt-out variables and
build its own network fence.

**Recommendation:** keep Shannon for v0.4 as decided. Plan Strix for a later
version as a separate `strix_pentest` action, start it in **black-box mode** (a
loopback URL, no source), and switch only after one recorded real run has
confirmed the open questions at the end of this document.

## At a glance

| | Shannon (current) | Strix |
| --- | --- | --- |
| Licence | AGPL-3.0 | Apache-2.0 |
| Package | npm `@keygraph/shannon@3.6.1` | PyPI `strix-agent==1.8.0` (Python 3.12+), or a standalone binary from GitHub releases |
| Integrity | npm sha512 for the tarball, rechecked before each run | sha256 per platform for each wheel and binary, published on PyPI and on the GitHub release |
| Sandbox image | `keygraph/shannon:3.6.1`, a tag | `ghcr.io/usestrix/strix-sandbox:1.4.2`, a tag; built from `kalilinux/kali-rolling:latest` |
| Non-interactive | `start` returns at once; the worker runs on (about 1 to 1.5 h) | `-n` blocks until the scan ends; exit 0 = no findings, 2 = findings, 1 = error |
| Source input | Required (`-r <repo>`) | Optional: a URL alone runs a black-box test |
| Model provider | Configured in Shannon's own setup wizard | Any LiteLLM provider through `STRIX_LLM` and `LLM_API_KEY`, or a ChatGPT sign-in; saved to `~/.strix/cli-config.json` |
| Cost cap | None | `--max-budget <USD>` (an estimate, checked after each model reply) and `--max-turns` |
| Results | `.shannon/` | `strix_runs/<run>/`: `penetration_test_report.md`, `vulnerabilities/<id>.md`, `findings.sarif`, `run.json`, `events.jsonl` |

## Licence

Strix is Apache-2.0, a permissive licence. Security Gate could document it,
call it, and even bundle or modify it, as long as it keeps the licence and
NOTICE text. That removes the open AGPL review in
[`docs/TIER2_SHANNON.md`](../TIER2_SHANNON.md). Two caveats:

- The sandbox image bundles many third-party tools (Caido, ZAP, sqlmap, Nuclei
  and others) under their own licences. Running the image as a separate program,
  as Security Gate does with Shannon today, is not affected; redistributing the
  image would need its own review.
- Strix's makers also sell a hosted service. The open-source CLI includes
  `strix cloud` commands that upload source to their platform. Security Gate must
  never call them; see "What would have to be rebuilt".

## Security Gate's Tier 2 safety rules

The gates live in `mcp-server/lib/shannon.mjs`, `mcp-server/lib/handbrake.mjs`
and `packages/core/src/authorization.mjs`. None of them call Shannon, so all of
them carry over.

| Rule | Can Strix satisfy it? | Notes |
| --- | --- | --- |
| **Policy opt-in** (`dynamic` and `external_ai` both `true`) | **Yes, unchanged.** | Add a `strix_pentest` entry to `OPERATION_KINDS` with the same two grants. A black-box run still sends the target's responses to a model provider, so it still needs `external_ai`. |
| **One-time receipt** | **Yes, unchanged.** | The same binding (loopback target, `disposable_target: true`, network destination equal to the target host) works. The disclosure text must change: Strix writes to the source folder it is given (see below), sends usage data by default, and can be given an MCP server list from `~/.strix/`. |
| **Loopback-only target** | **Partly.** | Security Gate can keep validating `127.0.0.1` / `[::1]` before anything runs. Strix rewrites any loopback target to `host.docker.internal` itself, so `containerTarget()` is no longer needed. But Strix does **not** enforce that the agent stays on that target. The sandbox container joins Docker's default network with `NET_ADMIN` and `NET_RAW` added, and with `host.docker.internal` mapped to the host. Nothing in the open-source code limits which hosts it contacts: the only host filter is a Caido proxy scope that the agent edits itself. So the agent can reach the internet, the local network and every port on the host. Security Gate would have to fence it; see "What would have to be rebuilt". Shannon's worker probably has the same gap; it has not been checked either. |
| **Refusal on production signals** | **Yes, unchanged.** | `runHandbrakeScan` runs before Strix is called. In white-box mode Strix mounts the whole folder, `.env*` files included, so if the handbrake passes but the folder holds real secrets, they can still reach the model. Staging a filtered copy fixes this (below). |
| **Pinned version** | **Yes, better than Shannon for the CLI, the same for the image.** | Pin `strix-agent==1.8.0` and install it with `pip --require-hashes`, using the five per-platform wheel hashes, or download the release binary and check its sha256. Strix publishes `uv.lock` with hashes, so its dependencies can be pinned too, which they cannot be for Shannon today. The sandbox image is a tag (`STRIX_IMAGE`) built on a moving Kali base. Whether `STRIX_IMAGE` accepts a `@sha256:` digest is untested. Self-update must be off: set `STRIX_NO_UPDATE_CHECK=1` and never call `strix --update`. The official `curl … \| bash` installer fetches "latest" and checks no hash, so Security Gate must not recommend it. |

## What Strix does with source

- **White-box** (`--target ./dir`): the folder is bind-mounted into the sandbox
  at `/workspace`, **writable**. Strix's docs say the agent "edits your real
  files" (`.git` excepted) and advise committing first. The agent reads whatever
  it chooses there, and anything it reads goes to the model. The CLI has no
  read-only flag: the code has a `read_only` field, but nothing sets it for a
  local folder.
- **Black-box** (`--target http://127.0.0.1:PORT`): no source is mounted. The
  model sees the target's HTTP responses and anything the tools inside the
  sandbox produce.
- **Extra files** (`--workspace-file PATH[:DEST]`) are copied in, and the prompt
  tells the agent they are data, not instructions.
- **Outbound traffic besides the model**: PostHog, Scarf and OpenTelemetry
  telemetry is **on by default** (`STRIX_TELEMETRY=0` turns it off). Web search
  goes to Exa or Perplexity, but only if their keys are set. OpenTelemetry export
  leaves the machine only if `TRACELOOP_*` is set. Strix also checks for updates.
- **MCP servers**: Strix can connect the agent to MCP servers listed in
  `~/.strix/mcp-servers.json`, or passed with `--mcp-config` and `--mcp-server`.
  A user's own list there would widen what the agent can reach.

The model calls are made by the Strix process on the host. The sandbox only runs
tools. That split matters for the network fence: the sandbox itself does not
need internet access.

## What would have to be rebuilt

1. **Adapter** `mcp-server/lib/strix.mjs` with a `STRIX_PIN` holding the
   version, the per-platform hashes and the image. The arguments would be:
   `strix -n --target <loopback URL> --scan-mode <quick|standard> --max-budget
   <USD> --max-turns <N>`, never a shell string.
2. **Job model.** Shannon's `start` returns and its worker runs on. Strix `-n`
   runs in the foreground for minutes to hours. The 290-second limit of the
   managed job would have to become a long-running job with a hard timeout, and
   `stop` would mean ending the process and removing the container. Strix labels
   its containers, which should make that cleanup possible.
3. **Environment.** Pass a fixed allowlist: `HOME` (or a dedicated `--config`
   file), Docker variables, `STRIX_TELEMETRY=0`, `STRIX_NO_UPDATE_CHECK=1`. Never
   pass `TRACELOOP_*`, `EXA_API_KEY`, `PERPLEXITY_API_KEY` or `POSTMAN_API_KEY`,
   and give no MCP config. As with Shannon, the user configures the provider key
   themselves and Security Gate never touches it.
4. **Source staging (white-box only).** Copy a filtered snapshot (no `.env*`, no
   key files, no `.git`) into a temporary folder and give Strix that, so its
   writes and reads never touch the real tree. The receipt could bind that
   snapshot's file manifest, as DeepSec receipts already do.
5. **Network fence.** Strix reads `STRIX_DOCKER_SANDBOX_NETWORK`, which puts the
   sandbox on a named Docker network. Security Gate would create a network with
   no internet access that reaches only the target port, and verify this by
   probing an outside address from inside the sandbox before the scan starts.
   This is new code, and Docker Desktop, OrbStack and Linux each handle the host
   gateway differently.
6. **Results.** Read `strix_runs/<run>/` with `listConfinedFiles`, the way the
   `report` action reads `.shannon/` today. `findings.sarif` would let Tier 2
   results join the existing report view. As now, return no pass or fail verdict.
   The exit code is a fact about the findings, not a safety verdict.
7. **Docs, tests and disclosure.** A new `docs/TIER2_STRIX.md`, stand-in tests
   in the style of the Shannon ones, and new receipt disclosure text. The
   handbrake, policy, receipt and loopback validation code would be reused as is.

## Open questions

1. **Does the agent stay on target?** Confirm in a real run, with a network
   capture, which hosts the sandbox contacts in black-box mode. The source shows
   no host enforcement.
2. **Can the image be pinned by digest?** Does `STRIX_IMAGE=ghcr.io/usestrix/strix-sandbox@sha256:…`
   work, and is the image published with a stable digest per release?
3. **Does the fence hold?** Does a custom network from
   `STRIX_DOCKER_SANDBOX_NETWORK` still reach the host target, without internet
   access, on Docker Desktop for macOS?
4. **Is telemetry really off?** With `STRIX_TELEMETRY=0`, are there truly no
   PostHog or Scarf requests? The same check is needed for the update notice
   with `STRIX_NO_UPDATE_CHECK=1`.
5. **What do quick and standard scans cost and take** against a small loopback
   app, and does `--max-budget` stop the run close to the cap?
6. **Model access.** Strix's docs say some recommended frontier models need
   vendor cyber-programme approval. Check which providers work for a typical
   user without it.
7. **White-box or black-box?** Is black-box testing alone useful enough for
   Tier 2, or is the staged white-box mode worth its extra code?
8. **Release pace.** `strix-agent` releases often (PyPI lists 1.4.1 to 1.8.0 among
   its most recent releases). Every pin bump needs the checks above repeated.
