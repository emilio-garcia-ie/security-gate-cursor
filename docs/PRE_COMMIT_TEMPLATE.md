# Pre-commit template (Tier 1 CLI)

Copy this pattern into **your application repository** (or into Security Gate’s own repo) if you want **git** to run static checks before each commit. This is **documentation only** — Security Gate does not install hooks automatically.

**Prerequisites**

- Repository root has **`package.json`** scripts (or equivalent) for:
  - **`npm run scan:staged`** — requires `git` and host **`semgrep`** on `PATH` (see [`CONFIGURATION_MAP.md`](CONFIGURATION_MAP.md) §3.5).
  - **`npm run audit:deps`** — best-effort `npm audit` / `pip-audit` / `cargo audit` (see same doc §3.5; monorepos with lockfile only under `mcp-server/` are supported when using Security Gate’s script).
- Developers run **`chmod +x .git/hooks/pre-commit`** after creating the hook file.

---

## Option A — single repo hook (`.git/hooks/pre-commit`)

Create **`.git/hooks/pre-commit`** (not committed to git by default) with:

```sh
#!/usr/bin/env sh
set -eu
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

if [ -f package.json ] && grep -q '"scan:staged"' package.json 2>/dev/null; then
  npm run scan:staged || exit 1
fi

if [ -f package.json ] && grep -q '"audit:deps"' package.json 2>/dev/null; then
  npm run audit:deps || exit 1
fi

exit 0
```

Adjust script names if your `package.json` uses different keys. If **`scan:staged`** is too strict for every commit, run it only on `main` via branch check, or move it to a **`pre-push`** hook instead.

---

## Option B — committed hooks directory (`core.hooksPath`)

1. Add a directory such as **`git-hooks/`** at the repo root and commit a **`pre-commit`** file there (same body as above).
2. Each clone runs once:

   ```sh
   git config core.hooksPath git-hooks
   ```

Document that step in **`README.md`** or onboarding so new contributors do not skip hooks.

---

## Option C — Husky / Lefthook / pre-commit framework

If you already use **Husky**, **Lefthook**, or the **pre-commit** (Python) framework, add **`npm run scan:staged`** and **`npm run audit:deps`** as stages there instead of raw shell. Keep **`set -eu`** (or your framework’s fail-fast equivalent) so advisory exits propagate.

---

## Notes

- **`scan:staged`** exits non-zero when Semgrep reports findings — tune **`SEMGREP_STAGED_CONFIG`** or scope if needed.
- **`audit:deps`** exit codes: **1** = at least one audit reported vulnerabilities; **2** = tool error. Treat **1** as policy (block or warn) per team norms.
- For **Cursor-only** workflows without git hooks, agents should still follow **`rules/security-planning.mdc`** and suggest these commands when the diff matches manifest or risky-feature triggers.
