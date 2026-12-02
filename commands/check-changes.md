---
name: check-changes
description: check changes with Security Gate
---

Call security_gate_check with `scope="changes"`. The host-configured application workspace is authoritative; pass `workspaceRoot` only when needed for compatibility and only if it is the same absolute host workspace. Explain state, verdict, coverage and limitations. Do not broaden an empty scope, access the network, or apply fixes.
