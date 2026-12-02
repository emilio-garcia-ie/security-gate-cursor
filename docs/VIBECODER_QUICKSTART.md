# Security Gate — Vibecoder Quickstart (English)

> Historical quickstart. For v0.4 use [Current workflow](CURRENT_WORKFLOW.md). The instructions below predate the packaged artifact, exact scope workflow, trusted host workspace boundary, offline Semgrep default, and disabled advanced actions; they are retained only as repository history.

**Big picture (diagrams + flows):** start with [`ARCHITECTURE_AND_FLOWS.md`](ARCHITECTURE_AND_FLOWS.md); quick questions → [`FAQ.md`](FAQ.md). **Install + demos in one place (route map):** [`DEMO_INSTALL_AND_RUNBOOK.md`](DEMO_INSTALL_AND_RUNBOOK.md).

This path is for builders who want **simple steps** and **plain language**. It works on **macOS**, **Windows**, and **Linux** — install steps differ slightly; see `SETUP.md` for copy-paste commands per OS.

## What you get

- Safer coding defaults (rules)
- A checklist mindset before risky changes (planning rule)
- A button-like workflow in Cursor via MCP tools:
  - “Is it safe to run scary tests?” (`handbrake_scan`)
  - “What does my project roughly look like to a security tool?” (`project_profile`)
  - “Refresh known vulnerability notes” (`intel_refresh` → `layer2_brief`)
  - “Spin up isolated scanners in Docker” (`lab_bootstrap`, optional)

## 1) Install the plugin (local)

Ask a developer to do this once:

### macOS / Linux

```bash
cd /path/to/security-gate-cursor
mkdir -p ~/.cursor/plugins/local
ln -s "$(pwd)" ~/.cursor/plugins/local/security-gate
```

### Windows

If symlink does not work, **copy** the whole folder into:

`%USERPROFILE%\.cursor\plugins\local\security-gate`

Example from **inside** the repo folder (PowerShell):

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.cursor\plugins\local" | Out-Null
Copy-Item -Recurse -Force . "$env:USERPROFILE\.cursor\plugins\local\security-gate"
```

Then restart Cursor.

## 1b) One-line setup (developers)

From the cloned repo root:

```bash
npm run onboard
```

Use `--dry-run` to preview, `--locale=es` for Spanish messages, or `--keys` for optional API key hints. Full mapping: `docs/LLM_AND_KEYS_MATRIX.md`.

## 2) Turn on Node for the security helper

The helper uses Node.js **18.18+**.

## 3) Run the “safety check” before anything intense

In Cursor, use the MCP tool:

- **`handbrake_scan`**

If it says dynamic testing is **not allowed**, that is intentional. Do not run live hacking tools against that setup.

## 3b) Optional: quick project fingerprint

In Cursor, run MCP tool **`project_profile`** if you want a plain-language summary of what the repo “looks like” to the tool (languages, frameworks, rough hints).

## 3c) Before you commit (static scan on staged files)

From the **Security Gate repo root** (or any repo that has this script copied), with **`git`** and host **`semgrep`** on your `PATH`:

```bash
npm run scan:staged
```

That runs Semgrep on **only the files you have staged** (`git add`), so you catch issues before the commit. Override the ruleset with `SEMGREP_STAGED_CONFIG=p/owasp-top-ten npm run scan:staged` if you want a stricter pass. Full behavior: [`docs/CONFIGURATION_MAP.md`](CONFIGURATION_MAP.md) §3.5.

## 4) Optional: refresh known issue notes

Run:

- **`intel_refresh`**

Then ask the agent to run:

- **`layer2_brief`**

You should see **facts from the local cache**, not guesses: a **CISA KEV** snapshot summary (full catalog cached for context), an **Act first** block when CVEs from OSV also appear in KEV (heuristic id match only), plus **npm OSV** rows from `package.json`. Run **`intel_refresh` first** so `.security-gate/cache/` is populated (including `cvesFromOsv` on each OSV row).

## 4b) Optional: isolated Semgrep + Crucible (Docker)

If you have **Docker Desktop / Engine** working, run MCP tool **`lab_bootstrap`**:

- `action=install_plan` — copy-paste hints if Docker or Python is missing (macOS / Windows / Linux).
- `action=start` (or `action=status` with `autoStartIfReady=true`) — pulls/builds containers for Tier-1 Semgrep + Crucible CLI (see `SETUP.md` → Scanner lab).

## 5) Demo apps (optional)

To try the **bundled vulnerable demo apps** in Docker (“digital cage”), from the repo root:

```bash
npm run clone-demo-targets
docker compose up -d webapp-target
```

(On macOS/Linux you can use `./scripts/clone-demo-targets.sh` instead if you prefer Bash.)

Prefer **`npm run demo:webapp`** / **`npm run demo:agent`** for auto-picked ports — see the [README](../README.md) **Demo targets** section.

This keeps the risky app in a container.

## 6) API keys (only if you use paid tools)

If you later connect Shannon / Crucible / **DeepSec via `deepsec_review`** / optional scanners, you will need API keys. Security Gate's core flow (Layer 1 rules, `project_profile`, `intel_refresh`, `layer2_brief`, **`semgrep_scan`**, `handbrake_scan`, `lab_bootstrap`'s `semgrep-lab`) does **not** require any key.

Start here:

- OpenAI: `https://platform.openai.com/api-keys`
- Anthropic: `https://console.anthropic.com/`
- Groq: `https://console.groq.com/`
- Vercel AI Gateway (often used for DeepSec setups): `https://vercel.com/docs/ai-gateway` (**Confidence: Med** — verify current product naming/URLs in your month/year)

**Semgrep / OSV / CISA KEV**: no key required for **`intel_refresh`** / **`layer2_brief`** in this template (public HTTPS feeds + cache under `.security-gate/cache/`).

**NVD**: you can request a free API key for higher rate limits when calling the NVD API yourself (`https://nvd.nist.gov/developers/request-an-api-key`). The **bundled `mcp-server` today does not read `NVD_API_KEY`** or ingest NVD; that is roadmap work (`docs/ROADMAP.md`, `docs/API_KEY_ACQUISITION.md`).

## Pre-demo checklist (live demo or recording)

Run in order (about 2–5 minutes once machines are set up):

1. **Plugin:** `~/.cursor/plugins/local/security-gate` → your clone; **Security Gate** enabled in Cursor; MCP **security-gate** ON (see [`SETUP.md`](../SETUP.md) if tools are missing).
2. **Smoke:** `cd mcp-server && npm install && npm run smoke:all` — confirms Node + MCP + handbrake + hooks path.
3. **Chat:** call **`handbrake_scan`** on the workspace you will demo.
4. **Semgrep:** call **`semgrep_scan`** with `action=status` (host vs Docker engine).
5. **Optional (if you have local commits to show):** from repo root, **`npm run scan:staged`** (needs `git` + host `semgrep` on `PATH`).
6. **Optional:** **`npm run audit:deps`** — runs `npm audit` / `pip-audit` / `cargo audit` when manifests and tools exist (see [`CONFIGURATION_MAP.md`](CONFIGURATION_MAP.md) §3.5).
7. **Demos:** **`npm run demo:webapp`** or **`npm run demo:agent`** (backward-compatible alias **`npm run demo:up`** starts the webapp only) — confirm printed **`http://127.0.0.1:…`** URLs load.

## Need technical detail?

Open [`TECHNICAL_DEEP_DIVE.md`](TECHNICAL_DEEP_DIVE.md) and [`ARCHITECTURE_AND_FLOWS.md`](ARCHITECTURE_AND_FLOWS.md) for diagrams and outputs.
