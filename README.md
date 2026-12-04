# Security Gate

A Cursor plugin that checks the code you just changed, explains what it found, and rechecks after you fix it. Everything in the default path runs on your machine.

```text
check → understand → fix → recheck
```

> **Status: v0.4 development candidate.** The checks below are built and covered by automated tests. The packaged plugin has been loaded and used in one live Cursor session (Cursor 3.32, macOS), and two of the three advanced actions (AI review, pentest) have not completed a real run. The last tagged release is v0.3.2 on `main`. Details are in [What is and is not proven](#what-is-and-is-not-proven).

## The loop

1. **Check.** Ask Cursor to "check my changes". Security Gate scans exactly the files you changed with its own bundled rules, offline.
2. **Understand.** Each finding names the rule, the file and line, and what an attacker could do. The result also says what was *not* covered, so an empty result is never mistaken for a clean one.
3. **Fix.** You decide what to change. Security Gate never edits code, stages files, upgrades packages or silences a finding by itself.
4. **Recheck.** The same files and rules are run again, so you can see the finding is gone.

Every result has a `state` (did the check finish) and a `verdict` (what it found). Only `completed` + `pass` means "everything selected was scanned and nothing matched". `partial`, `failed`, `blocked`, `cancelled` and `not_run` are never a pass, even with zero findings. A pass is not a security guarantee.

## The three layers

```mermaid
flowchart TB
  L1["Layer 1 · Rules<br/>guidance the AI reads before it writes code"]
  L2["Layer 2 · Planning<br/>known-vulnerability evidence for the feature being planned"]
  L3["Layer 3 · Orchestration<br/>a local MCP server that runs the checks"]
  L1 --> L2 --> L3
```

| Layer | What it is | Where it lives |
|---|---|---|
| **1. Rules** | Cursor rules and a skill that steer the AI toward secure defaults while it writes code. Advisory: they guide the model, they do not enforce anything. | `rules/`, `skills/` |
| **2. Planning** | A planning rule plus two tools that bring known-vulnerability data (OSV, CISA KEV) for your dependencies into the plan. | `rules/security-planning.mdc`, `intel_refresh`, `layer2_brief` |
| **3. Orchestration** | A local MCP server and a command-line tool that run the checks and store each result. This is the layer that produces evidence. | `mcp-server/`, `packages/` |

## What it checks

| Check | How to ask | Network | What it covers |
|---|---|---|---|
| **Code** | `check-changes`, or `security-gate check` | None | 59 bundled rules: injection, unsafe deserialization, weak crypto, disabled TLS checks and more in JavaScript, TypeScript, Python, Go, PHP and Java; secrets in any text file; Dockerfiles; GitHub Actions workflows; code that calls a language model. [Rule list](docs/RULES.md) |
| **Dependencies** | `check-dependencies`, or `--dependencies --allow-network` | Asks first | Known advisories for npm dependencies, and for Python and Rust when you have installed `pip-audit` or `cargo-audit`. Sends package names and versions, never code. |
| **Malicious packages** | Runs with the dependency check | Asks first | Packages reported as malware (OSV), versions published in the last few days, and an optional [GuardDog](https://github.com/DataDog/guarddog) scan. npm, Python (`requirements.txt` exact pins) and Rust (`Cargo.lock`). |
| **AI-agent setup** | `check-agent-setup`, or `--agents` | None | MCP configuration, agent instruction files, agent permissions and hooks in the project. [Details](docs/AGENT_SECURITY.md) |
| **Commit gate** | `security-gate hook install` | None | An opt-in git pre-commit hook that blocks a commit when the staged code has findings or the check could not finish. [Details](docs/PRE_COMMIT_TEMPLATE.md) |

Each check returns its own result. A code `pass` next to dependency `findings` is two results and is never merged into one verdict.

### Advanced actions (off by default)

Three actions can cost money, send code to an AI provider, or attack a running application. Each stays off until the project opts in with a `.security-gate.json` policy file **and** you approve the single run by typing `security-gate authorize` in your own terminal. Security Gate cannot issue that approval for you.

| Action | What it does | Guide |
|---|---|---|
| Scanner lab | Two idle Docker containers (Semgrep, Crucible) with the project mounted read-only and no outside network | [LAB.md](docs/LAB.md) |
| Tier 2: pentest | [Shannon](https://github.com/KeygraphHQ/shannon) runs real exploits against a copy of your app on loopback. Refused when production signals are present. | [TIER2_SHANNON.md](docs/TIER2_SHANNON.md) |
| Tier 3: AI review | [DeepSec](https://github.com/vercel-labs/deepsec) reviews the files you approved. Its agent can also read other project files and send them to your AI provider. | [TIER3_DEEPSEC.md](docs/TIER3_DEEPSEC.md) |

## Try it from a checkout

Requirements: Node 22 or 24, and [Semgrep](https://semgrep.dev/docs/getting-started/) installed by you. Security Gate never installs an engine, Docker or any other tool for you.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
node dist/cli/index.mjs doctor --artifact dist/cursor --json
```

`doctor` starts the packaged MCP server and runs the engine against one safe and one vulnerable sample. `ready` means the checks work on this machine; `installed_not_ready` means Semgrep is missing or did not behave as expected.

Then, from the repository you want to check:

```sh
node /path/to/security-gate-cursor/dist/cli/index.mjs check --scope changes
node /path/to/security-gate-cursor/dist/cli/index.mjs recheck --run RUN_ID
node /path/to/security-gate-cursor/dist/cli/index.mjs report --run RUN_ID --format html
```

Scopes: `changes` (default: modified and new files), `staged` (exactly what is in the git index) and `workspace` (everything eligible). An empty scope is `not_run`; it never widens to the whole project by itself. Exit codes: 0 pass, 1 findings, 2 incomplete.

Installing into Cursor is a separate, explicit step with a dry-run preview. See [Current workflow](docs/CURRENT_WORKFLOW.md) for `setup`, `upgrade`, `repair`, `uninstall` and `recover`.

## In Cursor

| Command | Does |
|---|---|
| `check-changes` | Checks the code you changed |
| `check-dependencies` | Adds the dependency and malicious-package checks, after asking about the network |
| `check-agent-setup` | Checks the project's AI-agent setup |
| `recheck` | Reruns a stored check on the same files |
| `show-report` | Renders a stored run as Markdown, JSON or HTML |
| `doctor` | Reports whether the checks are ready |

The MCP server exposes 13 tools. Three carry the workflow: `security_gate_check`, `security_gate_report` and `security_gate_status`. The others are `intel_refresh` and `layer2_brief` (planning evidence), `handbrake_scan` and `project_profile` (project metadata, never a verdict), and `lab_bootstrap`, `deepsec_review`, `shannon_pentest`, `semgrep_scan` and `llamafirewall_advisor` (the gated advanced actions and compatibility tools).

## Privacy

- The code check is offline. Selected files are copied to a private temporary folder, scanned, and the copy is removed. The rules are bundled; none are downloaded.
- Results are stored in `.security-gate/runs/` inside your project. There is no account, dashboard or telemetry.
- Network use is named, and the plugin's commands tell the AI to ask you first. The dependency checks send package names and versions to `registry.npmjs.org`, `api.osv.dev` and `api.deps.dev`. Without consent they return `blocked` and send nothing.
- That consent is given through the AI, and Security Gate cannot verify it. In testing, Cursor's AI once reused an earlier yes for a later command instead of asking again. From the terminal, network use needs `--allow-network`, which only you can type.
- Reports redact recognised credential formats and home paths. Other secrets can remain, so read a report before sharing it.
- The server can only read the workspace Cursor opened it for. It cannot be pointed at another repository.

## What is and is not proven

Proven by automated tests on every change (`npm run check`):

- Every bundled rule reports its vulnerable sample and stays silent on its safe sample, on the real Semgrep engine. CI installs Semgrep 1.176.1 for this, and the test run fails if the engine is missing.
- Result states, coverage accounting, policy and receipt gating, workspace confinement, the pre-commit gate with real git commits, and reproducible packaging.

Run for real on this repository during development: the code check, the dependency audit, the malicious-package lookups and the agent-setup check. The scanner lab was started, checked and stopped for real once, on macOS arm64 ([details](docs/LAB.md)).

Tried by hand in Cursor 3.32 on macOS: the packaged plugin installed with `setup`, loaded, and its `check-changes`, `check-dependencies`, `check-agent-setup` and `doctor` commands each returned a completed result through the plugin's own server. Cursor's AI asked before using the network for `check-dependencies`, but not when `check-agent-setup` reused that agreement.

Not yet proven:

- Other Cursor versions, Linux and multi-folder workspaces (with several folders open, the server refuses rather than guess which one to check).
- A real DeepSec review or a real Shannon pentest. Their gating is tested against stand-ins only.
- How often the rules misfire on real projects. The samples are small.
- Windows. Development and CI use macOS and Linux.

## Documentation

| Read | For |
|---|---|
| [Current workflow](docs/CURRENT_WORKFLOW.md) | The full reference: result meanings, scopes, install lifecycle, privacy |
| [Bundled rules](docs/RULES.md) | Every rule, what it looks for, and its limits |
| [AI-agent security](docs/AGENT_SECURITY.md) | The agent-setup check and the language-model rules |
| [Pre-commit gate](docs/PRE_COMMIT_TEMPLATE.md) | Installing and removing the commit gate |
| [Lab](docs/LAB.md) · [Tier 2](docs/TIER2_SHANNON.md) · [Tier 3](docs/TIER3_DEEPSEC.md) | The advanced actions |
| [Standards mapping](docs/STANDARDS_MAPPING.md) | A qualitative mapping to OWASP and ISO 27001. Not a compliance claim. |

Documents written for v0.3 (`SETUP.md`, `docs/FAQ.md`, `docs/TROUBLESHOOTING.md`, `docs/ARCHITECTURE_AND_FLOWS.md`, `docs/ROADMAP.md` and others) are kept for history and carry a banner saying so. Where they disagree with this page or the current workflow, they are out of date.

## Credits

Security Gate runs or integrates these projects and bundles none of their rules or code: [Semgrep](https://semgrep.dev/docs) (static analysis engine), [OSV](https://osv.dev/) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (vulnerability data), [deps.dev](https://deps.dev/) (release dates), [GuardDog](https://github.com/DataDog/guarddog) (package heuristics), [DeepSec](https://github.com/vercel-labs/deepsec), [Shannon](https://github.com/KeygraphHQ/shannon), [Crucible](https://github.com/crucible-security/crucible) and [LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall).

## License

MIT. See [LICENSE](LICENSE).
