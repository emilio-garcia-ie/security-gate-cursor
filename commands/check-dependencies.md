---
name: check-dependencies
description: check dependencies for known vulnerabilities and malicious packages with Security Gate
---

First tell the user that this sends package names and versions to outside services (the npm registry, api.osv.dev and api.deps.dev) and ask them to agree. Ask every time this command runs, even if they agreed earlier in the conversation. Only after they agree, call security_gate_check with `scope="changes"`, `dependencies=true` and `networkAllowed=true`. Without agreement, call it without `networkAllowed`; the dependency results then come back `blocked` and nothing is sent.

Report three separate results and never merge their verdicts: the code check, `dependency_audit` (known advisories) and `malicious_packages`. In `malicious_packages`, raise any `known_malware` finding first, and list `signals.recent_releases` as versions to review, not as findings. Add `guarddog=true` only if the user asks for the deeper scan and has installed the pinned GuardDog version themselves; present its hits as heuristic results that need review, not proof of malware. A clean result does not show a package is safe. Do not apply fixes or change dependencies unless asked.
