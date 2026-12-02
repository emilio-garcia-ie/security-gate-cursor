---
name: recheck
description: recheck with Security Gate
---

Find the run ID the user wants to recheck; ask if it is ambiguous. Call security_gate_check with `recheck_of` set to that run ID, without scope. The host-configured workspace is authoritative; an optional compatibility `workspaceRoot` must be that same absolute root. Keep blocked or incomplete outcomes explicit.
