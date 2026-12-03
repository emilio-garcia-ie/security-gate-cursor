# AI-agent security checks

An AI coding agent acts on what its configuration lets it do and on what its instruction files tell it. Security Gate has two kinds of checks for that:

1. **The agent-setup check** reads the files in your project that steer AI agents: MCP configuration, instruction files, permissions and hooks.
2. **Rules for code that calls a language model** are part of the normal code check and look at your own application code.

Neither one runs an agent, calls a model or sends anything anywhere by default.

## The agent-setup check

Ask for it with any of these:

- In Cursor: the `check-agent-setup` command.
- MCP: `security_gate_check` with `agents: true`.
- Terminal: `security-gate check --agents`.

It returns `agent_security`, a result separate from the code check, with its own state, verdict and stored run. A code `pass` beside agent-setup `findings` is two results, not one.

### What it reads

Only files inside the workspace. Files in your home folder are not read.

| Kind | Files |
|---|---|
| MCP configuration | `.cursor/mcp.json`, `mcp.json`, `.mcp.json`, `.vscode/mcp.json` |
| Agent instructions | `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursor/rules/*.md(c)`, `rules/*.mdc`, `.claude/**/*.md`, `.agents/**/*.md`, `skills/**/SKILL.md` |
| Permissions | `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/cli.json` |
| Hooks | `hooks/hooks.json`, `.cursor/hooks.json` |

Files larger than 200,000 bytes, links, and more than 300 instruction files are not read; each is reported as an error and the result becomes `partial`.

### What it reports

Rule IDs are prefixed `agent-security.`.

| Rule | Severity | Meaning |
|---|---|---|
| `mcp-known-malware` | CRITICAL | An MCP server launches a package version that OSV lists as malicious. Only with the network lookup described below. |
| `mcp-download-and-run` | ERROR | An MCP server downloads a script and pipes it into a shell when it starts. |
| `mcp-plain-http` | ERROR | A remote MCP server is reached over unencrypted HTTP (loopback addresses are allowed). |
| `mcp-inline-secret` | ERROR | A secret is written directly in a server's `env`, `headers` or address. The value is never copied into the result. Rotate it. |
| `mcp-unpinned-package` | WARNING | A server is launched with `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run` or `pipx run` and no exact version, so a new or hijacked release runs with your access. |
| `instruction-hidden-text` | ERROR | An instruction file contains characters a person cannot see but a model reads: zero-width characters, direction overrides or Unicode tag characters. |
| `instruction-needs-review` | WARNING | An instruction file contains text that tells an agent to ignore its instructions, hide actions from the user, send secrets out, download and run something, or switch off safeguards. |
| `blanket-shell-approval` | ERROR | Agent settings approve every shell command in advance. |
| `risky-command-approval` | WARNING | Agent settings approve in advance a command that can destroy data or send it out (`sudo`, `rm -rf`, `curl`, `ssh`, forced push and similar). |
| `permission-checks-off` | ERROR | Agent settings switch permission checks off. |
| `mcp-auto-enable` | WARNING | Agent settings enable every project MCP server automatically. |
| `hook-download-and-run` | ERROR | A hook downloads a script and runs it. |

Two lists are signals, not findings: `signals.mcp_packages` (every package an MCP server launches, and whether it is pinned) and `signals.review` (things worth a look, such as a server started through a shell or given your whole home folder).

### Malware lookup for MCP packages

Pinned MCP packages can be looked up in OSV's malicious-package reports. This sends package names and versions to `api.osv.dev`, so it runs only when you also ask for the dependency check with network access:

- MCP: `agents: true`, `dependencies: true`, `networkAllowed: true`.
- Terminal: `security-gate check --agents --dependencies --allow-network`.

Packages without a fixed version cannot be looked up, because the version that will run is not known; they are already reported as `mcp-unpinned-package`. A failed lookup makes the result `partial`.

### How to read the result

- `completed` / `pass`: every agent file found was read and no pattern matched. It does not show the setup is safe.
- `completed` / `findings`: read each one. Instruction-file findings are pattern matches. They mean "a person should read this text", never "this is an attack".
- `partial`: a file could not be read or parsed, or a lookup failed. Not a pass.
- `not_run`: no agent file was found. Not a pass.

The terminal exit code is 1 if any requested result has findings and 2 if any is incomplete.

### Limits

- Text patterns are in English and cover a small set of phrasings. An instruction written differently, in another language, or split across lines is not matched.
- Only the listed file names and folders are read. An agent that takes instructions from somewhere else is not covered.
- The check does not know what an MCP server does once it runs, and does not inspect the server's code.
- It does not check the agent itself, the model, or prompts written at run time.
- How often these patterns misfire on real projects is not yet known.

## Rules for code that calls a language model

These are part of the bundled ruleset and run in every code check. Each exists for JavaScript/TypeScript and for Python.

| Check | Severity | Reports |
|---|---|---|
| Model output to code | ERROR | Text returned by a model reaches `eval`/`exec`, a shell command or the text of an SQL query. |
| Request data in system prompt | WARNING | Data from the web request is placed in the model's system prompt. |
| Tool runs a command | ERROR | A tool the model can call builds a command or code from its arguments. |
| Tool opens a path | WARNING | A tool the model can call opens a file path from its arguments with no folder check. |

Rule IDs, the APIs they recognise and their limits are in [RULES.md](RULES.md). The main limit: they do not detect a tool that returns another user's data because it trusts an identifier chosen by the model.

## What is not built

- **Isolated runs for the AI reviewer.** DeepSec (Tier 3) is an agent with shell access and currently runs directly on your machine. Running it inside a local Docker sandbox is planned and not implemented.
- **Run-time protection.** Nothing here filters prompts or model output while your application runs. `llamafirewall_advisor` only prints setup guidance for Meta's LlamaFirewall.
