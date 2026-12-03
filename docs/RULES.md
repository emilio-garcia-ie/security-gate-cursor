# Bundled rules

Security Gate ships its own Semgrep ruleset in `packages/core/rules/default.yml`. The rules were written for this project; no third-party rules are bundled. They run locally with the network disabled, so no code leaves the machine.

There are 23 rules for JavaScript, TypeScript and Python. Other languages are not checked: their files are reported as `not_applicable`.

## What the rules look for

| Rule | Languages | Severity | Weakness | Looks for |
|---|---|---|---|---|
| `hardcoded-password` | JS, TS, Python | ERROR | CWE-798 | Do not commit hard-coded passwords. |
| `hardcoded-secret` | JS, TS | ERROR | CWE-798 | A value that looks like a secret is assigned in code. |
| `py-hardcoded-secret` | Python | ERROR | CWE-798 | A value that looks like a secret is assigned in code. |
| `known-credential-format` | JS, TS, Python | ERROR | CWE-798 | This string has the format of a real service credential or private key. |
| `js-dynamic-code` | JS, TS | ERROR | CWE-95 | eval and new Function run a string as code. |
| `js-shell-command` | JS, TS | ERROR | CWE-78 | This runs a command through a shell with a value built at run time. |
| `js-sql-built-from-strings` | JS, TS | ERROR | CWE-89 | This SQL statement is built by joining strings. |
| `js-tls-check-disabled` | JS, TS | ERROR | CWE-295 | Certificate checking is switched off, so the connection can be intercepted. |
| `js-weak-hash` | JS, TS | WARNING | CWE-327 | MD5 and SHA-1 are broken for security use. |
| `js-html-from-variable` | JS, TS | WARNING | CWE-79 | Writing a variable into the page as HTML lets it run scripts if it contains markup. |
| `js-jwt-not-verified` | JS, TS | ERROR | CWE-347 | This accepts a token without checking its signature, so anyone can forge one. |
| `js-request-to-command` (follows request data) | JS, TS | ERROR | CWE-78 | Data from the request reaches a command or code execution call. |
| `js-request-to-file-path` (follows request data) | JS, TS | ERROR | CWE-22 | Data from the request is used as a file path. |
| `js-request-to-redirect` (follows request data) | JS, TS | WARNING | CWE-601 | The redirect target comes from the request, so a link to your site can send people to an attacker's site. |
| `py-dynamic-code` | Python | ERROR | CWE-95 | eval and exec run a string as code. |
| `py-shell-command` | Python | ERROR | CWE-78 | This runs a command through a shell. |
| `py-sql-built-from-strings` | Python | ERROR | CWE-89 | This SQL statement is built by formatting a string. |
| `py-unsafe-deserialization` | Python | ERROR | CWE-502 | Loading this format runs code chosen by whoever wrote the data. |
| `py-tls-check-disabled` | Python | ERROR | CWE-295 | Certificate checking is switched off, so the connection can be intercepted. |
| `py-weak-hash` | Python | WARNING | CWE-327 | MD5 and SHA-1 are broken for security use. |
| `py-debug-server` | Python | WARNING | CWE-489 | A web server started in debug mode lets anyone who can reach it run code. |
| `py-request-to-command` (follows request data) | Python | ERROR | CWE-78 | Data from the request reaches a command or code execution call. |
| `py-request-to-file-path` (follows request data) | Python | ERROR | CWE-22 | Data from the request is used as a file path. |

Rules marked "follows request data" trace values from an incoming web request (Express-style `req.query`, `req.params`, `req.body`; Flask and Django `request.args`, `request.form` and similar) to a dangerous call within one function.

## What a result means

- A finding is a pattern match. It tells you where to look; it is not proof of an exploitable bug.
- A pass means none of these patterns matched in the covered files. It is not a security guarantee.
- The rules do not follow data across functions or files, do not know your framework's built-in protections, and cover only the patterns listed above.
- Secret detection matches assignments to names such as `api_key`, `secret` or `token`, and a few well-known credential formats. Other secrets are not detected.

## How the rules are tested

Every rule has a vulnerable and a safe sample in `packages/core/test/fixtures/ruleset-cases.mjs`. Where Semgrep is installed, `npm test` runs the real engine over all samples and requires each vulnerable sample to be reported by its rule and every safe sample to be reported by no rule. Without Semgrep that test is skipped; the structural checks still run.

The readiness probe (`security_gate_status` with `probe: true`) keeps using the hard-coded password rule with one safe and one vulnerable fixture.
