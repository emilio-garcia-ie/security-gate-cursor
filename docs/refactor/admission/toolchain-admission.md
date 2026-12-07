# Supported-toolchain admission — 2026-09-07

This is an evidence record, not approval to execute any vendor tool.

The lock records the release archives whose integrity was read from npm or PyPI
and verified locally where an npm archive was downloaded. It intentionally does
not claim source-commit identity, complete transitive dependency review,
container image provenance, model compatibility, or redistributable Semgrep
payloads.

## Candidate status

| Component | Candidate | Status | Blocking review |
|---|---|---|---|
| DeepSec | npm `deepsec@2.3.9` | Pending | Commands, nested lock, model/provider contract, shell/network behavior |
| Shannon | npm `@keygraph/shannon@3.6.1` | Accepted as a separate program (owner decision, 2026-12-04) | Not bundled, copied or modified; the user installs the pinned release and Security Gate launches it. Container/image contract and a real run remain |
| Crucible | PyPI `crucible-security==0.18.3` | Pending | Locked 25-wheel Linux/ARM64 build input exists; suites, attacker/judge network routes, and real runtime validation remain |
| LlamaFirewall | PyPI `llamafirewall==1.0.3` | Blocked | Upstream repository carries the Llama 3.2 Community License; model weights, download and scanner behavior must be reviewed |
| Semgrep | `1.176.1` | Pending | macOS ARM64 wheel set launches offline; payload lock, redistribution notices, streaming artifact manifest, and release assembly remain |

## Verified archive facts

- `deepsec@2.3.9`: npm registry integrity `sha512-A+UeBkY6PKf96d00tYoJheRqQPRP0DlTf598ElURZVTb2Fa3yhzcW5o4jhm+8hOzI+VTmTv4fJl0DkOj7RWWGQ==`; local SHA-512 is recorded in `toolchain-lock.json`.
- `@keygraph/shannon@3.1.0`: npm registry integrity `sha512-yV/z++tTfcPKh8XVS4Lrqi/qRoGXyern7sNXCwG/pmlC+kt1EHwNLU01F5ycsDlwiczlkQq+QvGX3ea4AUm9ZQ==`; local SHA-512 is recorded in `toolchain-lock.json`.
- `crucible-security==0.18.3`: published wheel SHA-256 `dd110f497d3a4259e61c730bb7b6eff7f716d3f8848fa3a45baeef98d82a2857`.
- `llamafirewall==1.0.3`: published wheel SHA-256 `7bc110f4322c5eefb112fcde83b21da67176de4fa9036c184b14bf04f1ea4b30`.

The capture-time source heads are in the lock for comparison only. A head is
not release provenance: each admitted distribution still needs a source-archive
or publisher-attestation linkage to the exact published artifact.

## Immutable lab candidates (still unsupported)

- The experimental Semgrep lab now names `semgrep/semgrep:1.176.1` by its
  Linux/ARM64 manifest digest
  `sha256:35887b09ae583b36a052e2f2bb66ee17d9212151ca0945c1c9776f89df0e838f`.
- The experimental Crucible Dockerfile now names
  `python:3.12.11-slim-bookworm` by Linux/ARM64 digest
  `sha256:9bb659dc6d5218917236f3711e866a5634bb4c2f208de9d4533aa4863f57c1d3`
  and installs only the 25 hashed wheels in
  `docker/lab/crucible/requirements.lock`.

These are build inputs, not an admission decision. The lab remains under the
`unsupported-experimental` profile and cannot make a supported-vendor claim.

## Semgrep macOS/ARM64 payload feasibility

On 2026-09-07, the published
`semgrep-1.176.1-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-macosx_11_0_arm64.whl`
was downloaded with SHA-256
`ce35dc0b9c34bb95e16f487699646a461e9b2aceda073e773526e0836dbf73ba`.
It is a 49.9 MB macOS/ARM64 wheel that includes `semgrep-core`, native dylibs,
and a declared `LGPL-2.1-or-later` license expression. A 66-wheel, 61 MB
Python 3.12 dependency set was resolved for that exact candidate and installed
into an isolated temporary virtual environment using `--no-index`; the bundled
`semgrep --version` reported `1.176.1`.

This validates the Semgrep wheel set against the machine's Python 3.12. It
does **not** validate a relocatable payload: a Python virtual environment has
an absolute interpreter reference and must not be copied into a plugin. A
separate exact embeddable-Python artifact is therefore an admission prerequisite
for the bundled-engine design.

A portable-runtime candidate was then qualified without treating it as shipped:
Astral's `cpython-3.12.14+20260901-aarch64-apple-darwin-install_only` archive
was verified against SHA-256
`3ee3ee547cedfeb7c2b16b2b7156039f7b470bb8f857e226fd3d2eb11db83c76`.
The full 66-wheel macOS/ARM64 input set and every SHA-256 are recorded in
[`engines/semgrep-macos-arm64.lock.json`](../../../engines/semgrep-macos-arm64.lock.json).
After copying that runtime to a new path, a relative launcher selected the
payload's own Python and certificate bundle. Through Security Gate's private
Semgrep runtime state, it reported `1.176.1` and passed both the safe and
known-finding fixtures. This is relocation qualification only: the launcher,
payload, and temporary fixture data have not been added to a distributable
artifact.

The relocated candidate also passed the payload-manifest verifier at
`359,081,276` bytes across `6,975` files/links, including nine confined
relative symlinks. Its inventory digest was
`24fb32ea802c5f321bc82545f8e3a0bc53034aea908f5ef0ea0cbf56f0012c81`.
The verifier streams hashes, bounds the reviewed payload, and rejects special
files or any link that escapes the payload root. This evidence is intentionally
kept outside the release artifact until its reproducible builder and v2
artifact integration were completed and verified.

The reproducible offline builder is now available as
`npm run build:engine -- --python-archive <verified-archive> --wheelhouse <verified-wheelhouse> --output <new-directory>`.
It verifies the standalone Python archive and all 66 wheels before extracting
or invoking the embedded Python, installs with `--no-index --require-hashes`,
creates a relative launcher, then writes and re-verifies a streaming payload
manifest. The launcher disables Python bytecode writes so a normal scan cannot
mutate the verified payload. Its corrected 2026-09-07 proof build produced
4,537 entries and 325,547,984
bytes with manifest SHA-256
`a95952394f5edfc504598471a5c07f5caa8f2bb3bdf6a5b2023cd2504000d381`.
After copying that builder output to a different location, the launcher again
reported Semgrep `1.176.1` and passed the safe and known-finding readiness
fixtures. The v2 Cursor artifact independently re-verifies the payload
manifest by streaming and the packaged MCP and CLI doctor both pass the same
fixtures with `PATH` restricted to `/usr/bin`. This remains an unsigned
qualification artifact, not a signed release or Cursor-host validation.

The repository still needs redistribution admission for the embeddable Python
runtime and Semgrep, a reproducible payload builder, an expanded streaming
artifact manifest, license-notice packaging, relocation and tamper tests, and a
real final-artifact installation test before bundled-engine support can be
claimed.

## Admission conditions

An integration may progress beyond discovery only after the chosen release has:

1. A reproducible artifact recipe with every direct and transitive dependency pinned and hashed.
2. A written license and redistribution disposition that the owner accepts.
3. Reviewed commands and configuration that cannot install, update, phone home, or use unapproved network routes.
4. Passing offline adapter fixtures and then passing integration tests in disposable environments.
5. Exact model/provider/destination disclosure and an approved authorization boundary.

## Latest local verification

On 2026-09-07, `npm audit --json` reported zero known vulnerabilities across
the locked production and development dependency tree. `npm run check` passed
215 tests after the Semgrep payload-lock validation was added. These results
do not admit vendors, authorize redistribution, or replace the required real
Docker, provider, Cursor, accessibility, and usability validation.
