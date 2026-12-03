# Bundled rules

Security Gate ships its own Semgrep ruleset in `packages/core/rules/default.yml`. The rules were written for this project; no third-party rules are bundled. They run locally with the network disabled, so no code leaves the machine.

There are 59 rules. Secret rules read every selected text file. The other rules cover JavaScript, TypeScript, Python (including code that calls a language model), Go, PHP, Java, Dockerfiles and GitHub Actions workflows.

## What the rules look for

### Any text file

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `known-credential-format` | ERROR | CWE-798 | This text has the format of a real service credential. |
| `private-key-block` | ERROR | CWE-321 | A private key is stored in this file. |
| `env-file-secret` | ERROR | CWE-798 | An environment file with a real-looking secret is part of the selected files. |

### JavaScript, TypeScript and Python

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `hardcoded-password` | ERROR | CWE-798 | Do not commit hard-coded passwords. |

### JavaScript and TypeScript

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `hardcoded-secret` | ERROR | CWE-798 | A value that looks like a secret is assigned in code. |
| `js-dynamic-code` | ERROR | CWE-95 | eval and new Function run a string as code. |
| `js-shell-command` | ERROR | CWE-78 | This runs a command through a shell with a value built at run time. |
| `js-sql-built-from-strings` | ERROR | CWE-89 | This SQL statement is built by joining strings. |
| `js-tls-check-disabled` | ERROR | CWE-295 | Certificate checking is switched off, so the connection can be intercepted. |
| `js-weak-hash` | WARNING | CWE-327 | MD5 and SHA-1 are broken for security use. |
| `js-html-from-variable` | WARNING | CWE-79 | Writing a variable into the page as HTML lets it run scripts if it contains markup. |
| `js-jwt-not-verified` | ERROR | CWE-347 | This accepts a token without checking its signature, so anyone can forge one. |
| `js-request-to-command` (follows request data) | ERROR | CWE-78 | Data from the request reaches a command or code execution call. |
| `js-request-to-file-path` (follows request data) | ERROR | CWE-22 | Data from the request is used as a file path. |
| `js-request-to-redirect` (follows request data) | WARNING | CWE-601 | The redirect target comes from the request, so a link to your site can send people to an attacker's site. |

### Python

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `py-hardcoded-secret` | ERROR | CWE-798 | A value that looks like a secret is assigned in code. |
| `py-dynamic-code` | ERROR | CWE-95 | eval and exec run a string as code. |
| `py-shell-command` | ERROR | CWE-78 | This runs a command through a shell. |
| `py-sql-built-from-strings` | ERROR | CWE-89 | This SQL statement is built by formatting a string. |
| `py-unsafe-deserialization` | ERROR | CWE-502 | Loading this format runs code chosen by whoever wrote the data. |
| `py-tls-check-disabled` | ERROR | CWE-295 | Certificate checking is switched off, so the connection can be intercepted. |
| `py-weak-hash` | WARNING | CWE-327 | MD5 and SHA-1 are broken for security use. |
| `py-debug-server` | WARNING | CWE-489 | A web server started in debug mode lets anyone who can reach it run code. |
| `py-request-to-command` (follows request data) | ERROR | CWE-78 | Data from the request reaches a command or code execution call. |
| `py-request-to-file-path` (follows request data) | ERROR | CWE-22 | Data from the request is used as a file path. |

### Code that calls a language model (JavaScript, TypeScript and Python)

Each rule exists twice, as `js-…` for JavaScript and TypeScript and `py-…` for Python.

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `js-llm-output-to-code`, `py-llm-output-to-code` (follows model output) | ERROR | CWE-94 | Text returned by a model reaches `eval`/`exec`, a shell command or the text of an SQL query. |
| `js-request-to-system-prompt`, `py-request-to-system-prompt` (follows request data) | WARNING | CWE-1427 | Data from the request is placed in the model's system prompt, so the sender can rewrite its instructions. |
| `js-llm-tool-runs-command`, `py-llm-tool-runs-command` | ERROR | CWE-78 | A tool the model can call builds a command or code from its arguments instead of running a fixed program. |
| `js-llm-tool-opens-path`, `py-llm-tool-opens-path` | WARNING | CWE-22 | A tool the model can call opens a file at a path from its arguments, with no check that the path stays inside an allowed folder. |

### Go

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `go-shell-command` | ERROR | CWE-78 | This runs a command through a shell with a value built at run time. |
| `go-sql-built-from-strings` | ERROR | CWE-89 | This SQL statement is built by formatting or joining strings. |
| `go-tls-check-disabled` | ERROR | CWE-295 | Certificate checking is switched off, so the connection can be intercepted. |
| `go-weak-hash` | WARNING | CWE-327 | MD5 and SHA-1 are broken for security use. |
| `go-request-to-file-path` (follows request data) | ERROR | CWE-22 | Data from the request is used as a file path. |
| `go-request-to-command` (follows request data) | ERROR | CWE-78 | Data from the request reaches a command execution call. |

### PHP

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `php-request-to-command` (follows request data) | ERROR | CWE-78 | Data from the request reaches a command or code execution call. |
| `php-request-to-sql` (follows request data) | ERROR | CWE-89 | Data from the request is placed directly in a SQL statement. |
| `php-request-to-include` (follows request data) | ERROR | CWE-98 | Data from the request chooses which file is loaded or opened. |
| `php-unsafe-deserialization` (follows request data) | ERROR | CWE-502 | unserialize on outside data can create objects that run code. |
| `php-tls-check-disabled` | ERROR | CWE-295 | Certificate checking is switched off, so the connection can be intercepted. |

### Java

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `java-shell-command` | ERROR | CWE-78 | This runs a command built by joining strings. |
| `java-sql-built-from-strings` | ERROR | CWE-89 | This SQL statement is built by joining or formatting strings. |
| `java-unsafe-deserialization` | ERROR | CWE-502 | Reading Java objects from a stream can run code chosen by whoever wrote the data. |
| `java-tls-check-disabled` | ERROR | CWE-295 | This accepts any certificate or host name, so the connection can be intercepted. |
| `java-weak-hash` | WARNING | CWE-327 | MD5 and SHA-1 are broken for security use. |
| `java-request-to-file-path` (follows request data) | ERROR | CWE-22 | Data from the request is used as a file path. |

### Dockerfile

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `docker-unpinned-base-image` | WARNING | CWE-829 | The base image uses the moving "latest" tag, so a rebuild can silently pull different, unreviewed contents. |
| `docker-secret-in-build` | ERROR | CWE-538 | A secret passed as ARG or ENV is stored in the image and its history, where anyone with the image can read it. |
| `docker-pipe-to-shell` | WARNING | CWE-494 | This downloads a script and runs it in one step, so whatever the server returns at build time runs unchecked. |
| `docker-add-from-url` | WARNING | CWE-494 | ADD with a URL downloads a file at build time without verifying it. |
| `docker-runs-as-root` | WARNING | CWE-250 | The image sets the user to root explicitly, so the application runs with full privileges inside the container. |

### GitHub Actions workflows

| Rule | Severity | Weakness | Looks for |
|---|---|---|---|
| `actions-script-injection` | ERROR | CWE-78 | Text an outsider controls (an issue title, a branch name, a commit message) is pasted into a shell script, so they can run commands in your workflow. |
| `actions-write-all` | WARNING | CWE-250 | This gives the workflow token write access to everything in the repository. |
| `actions-untrusted-checkout` | ERROR | CWE-829 | A pull_request_target workflow runs with the repository's secrets, and this one checks out the pull request's own code. |
| `actions-unpinned-action` | WARNING | CWE-829 | This third-party action is referenced by a tag or branch, which its owner can move to different code. |

Rules marked "follows request data" trace values from an incoming web request to a dangerous call within one function. The request sources are Express-style `req.query`/`req.params`/`req.body`, Flask and Django `request.args`/`request.form` and similar, Go `r.FormValue` and `r.URL.Query()`, PHP `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`, and Java `request.getParameter`.

## Which files each group reads

- **Any text file:** every selected text file, including `.env`, JSON, YAML and documentation. The `.env` rule reads only `.env`, `.env.*` and `*.env`, and skips `*.example`, `*.sample`, `*.template` and `*.dist`.
- **Dockerfile:** files named exactly `Dockerfile` and files ending in `.dockerfile`. A name such as `Dockerfile.dev` is not read by these rules (it is still read by the secret rules).
- **GitHub Actions:** `.yml` and `.yaml` files under `.github/workflows/`.
- **Languages:** by file extension.

Because the secret rules read every text file, a check with this ruleset has no "not applicable" files: a selected text file the engine did not scan is reported as a failure.

## What a result means

- A finding is a pattern match. It tells you where to look; it is not proof of an exploitable bug.
- A pass means none of these patterns matched in the covered files. It is not a security guarantee.
- The rules do not follow data across functions or files, do not know your framework's built-in protections, and cover only the patterns listed above.
- Secret detection matches a few well-known credential formats, private-key blocks, secret-named values in `.env` files, and assignments to names such as `api_key`, `secret` or `token` in JavaScript, TypeScript and Python. Other secrets are not detected.
- The language-model rules recognise a fixed set of APIs: model calls through the OpenAI, Anthropic and Google SDKs, the Vercel AI SDK and LangChain-style `invoke` on a variable whose name suggests a model; tools declared with `@tool`, `@function_tool`, `@<server>.tool`, the AI SDK's `tool({ execute })`, MCP `server.tool`/`registerTool` and LangChain's `DynamicTool`. Other frameworks are not recognised.
- The tool rules do not judge whether a check is sufficient: the path rule is silenced by any `startswith`/`startsWith`, `is_relative_to` or `commonpath` test in the handler, and the command rule accepts any fixed program with arguments passed as a list. They do not detect a tool that returns another user's data because it trusts an identifier chosen by the model.
- The Dockerfile "runs as root" rule only reports an explicit `USER root` that is never changed afterwards. An image with no `USER` line at all also runs as root and is not reported.
- The "unpinned action" rule reports third-party actions only; `actions/*` and `github/*` are not reported.

## How the rules are tested

Every rule has a vulnerable and a safe sample in `packages/core/test/fixtures/ruleset-cases.mjs`. Where Semgrep is installed, `npm test` runs the real engine over all samples and requires each vulnerable sample to be reported by its rule and every safe sample to be reported by no rule. Without Semgrep that test is skipped; the structural checks still run.

The samples are small. How often the rules misfire on real projects is not yet known.

The readiness probe (`security_gate_status` with `probe: true`) keeps using the hard-coded password rule with one safe and one vulnerable fixture.
