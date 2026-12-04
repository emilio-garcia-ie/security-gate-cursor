---
name: check-agent-setup
description: check this project's AI-agent setup (MCP servers, agent instruction files, agent permissions) with Security Gate
---

Call security_gate_check with `scope="changes"` and `agents=true`. This reads local files only: MCP configurations, agent instruction files (rules, skills, `AGENTS.md`, `CLAUDE.md` and similar), agent permission settings and hooks inside this workspace. Nothing is run and nothing is sent anywhere.

Report `agent_security` as its own result and never merge its verdict with the code check. Raise `mcp-known-malware`, `mcp-download-and-run`, `mcp-inline-secret` and `mcp-plain-http` findings first. For an inline secret, say where it is and that it should be rotated; never repeat the value. Present every `instruction-*` finding as text a person should read, not as proof of an attack: these are pattern matches. List `signals.review` as things to look at, not as findings. `not_run` means no agent file was found, which is not a pass, and a clean result does not show the setup is safe. Files in the user's home folder are not checked.

Do not add `dependencies` or `networkAllowed` to this call, even if the user agreed to network use earlier in the conversation. Pinned MCP packages are looked up in malware reports only together with the dependency check. Offer that afterwards as a separate step: it sends package names and versions to api.osv.dev, so ask the user again and wait for a yes before calling security_gate_check with `agents=true`, `dependencies=true` and `networkAllowed=true`. An earlier agreement does not carry over.

Do not edit MCP configurations, instruction files or settings unless asked.
