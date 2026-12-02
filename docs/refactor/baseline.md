# Security Gate v0.4 baseline

Verified: 2026-09-07 (local recovery copy)

## Recovery record

- Original local checkout: `<original local checkout>`.
- Recovery archive: `<local-backup>/security-gate-cursor-pre-refactor-20260907T030359Z.tar.gz`.
- Archive SHA-256: `bbc51ad1bc27466757bec7c65ebc66761827eaeedaf640ceedd3e423396fbe25`.
- A non-destructive `git fetch --refetch origin` did not repair the original object database. It still had a broken index cache-tree and fifteen missing blobs.
- Working copy for this refactor: `<local recovery copy>`.
- This copy is a fresh `origin` clone overlaid with all original working files except `.git`, `node_modules`, and `.DS_Store`. A dry-run `rsync` after the overlay reported no remaining source/content differences under that policy. `git fsck --full --no-reflogs` passes here.
- The original checkout and archive are retained untouched. Existing working-tree changes are intentionally preserved in this copy.

## Reproducible facts to correct

- The root has no canonical lockfile, unified quality command, or CI workflow.
- `mcp-server/package.json` and its nested lockfile disagree on package versions; the prior installed MCP SDK tree was incomplete.
- The MCP manifest resolves its executable through `${workspaceFolder}`, which makes a plugin installed outside an application repository non-relocatable.
- Semgrep result handling could report malformed or failed output as a clean zero-finding result.
- Staged scanning selected staged names but read working-tree bytes.
- OSV queries were derived from manifest ranges and KEV matching treated OSV `related` identifiers as identity.
- `scripts/audit-deps.mjs` is intentionally empty; it will be rebuilt from tested contracts rather than recovered from corrupt history.

## Preservation constraints

- Do not reset, overwrite, or discard pre-existing working-tree changes.
- Legacy `.security-gate` caches, reports, and project configuration are user data.
- The recovery archive is evidence only; implementation must never mutate it.
