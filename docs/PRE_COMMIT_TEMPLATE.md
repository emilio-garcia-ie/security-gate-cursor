# Pre-commit gate

Security Gate can install a git `pre-commit` hook that runs the local code check on your staged files and stops the commit when the check finds something or cannot complete.

**It is a guard, not enforcement.** `git commit --no-verify` (or `-n`) skips every pre-commit hook, including this one, and anyone with write access to `.git/hooks` can remove it. Use it to catch mistakes before they are committed, not as proof that a commit was checked.

**It runs the local code check only.** The hook runs Semgrep with the bundled rules against the staged content. It makes no network requests and does not run the dependency audit or the malicious-package check. Run `security-gate check --dependencies` yourself for those.

Nothing is installed unless you run the install command below.

## Commands

Run these from the repository you want to guard, or pass `--workspace PATH`.

```sh
security-gate hook install
```

```sh
security-gate hook status
```

```sh
security-gate hook uninstall
```

Add `--json` for machine-readable output. From a source checkout of Security Gate, use `node /path/to/security-gate-cursor/packages/cli/bin/security-gate.mjs hook install --workspace /path/to/your/repo`.

`install` writes `.git/hooks/pre-commit`, marked with the line `# security-gate:managed-pre-commit-hook`. It refuses, and changes nothing, when:

- a `pre-commit` hook already exists that Security Gate did not install;
- `core.hooksPath` is set (in any git configuration scope), because git then ignores `.git/hooks`;
- the workspace is not a git repository with a working tree.

Running `install` again on Security Gate's own hook is safe and rewrites it for the current CLI location. `uninstall` removes the hook only if it carries the marker line. `status` reports `installed`, `not_installed` or `foreign_hook`.

The hook calls the CLI that installed it by absolute path, with the Node executable that was running at the time. If either has moved or been removed, the hook blocks the commit with a one-line reason; run `security-gate hook install` again, or `security-gate hook uninstall`.

## What the hook runs

```sh
security-gate check --scope staged --gate
```

`--gate` uses these exit codes, and prints a short summary (state, verdict, number of findings, the first few findings as `path:line rule`) on stderr:

| Result | Exit code | Commit |
| --- | --- | --- |
| Check completed, no findings | 0 | allowed |
| Nothing staged is covered by any rule, so nothing was checked (no errors) | 0 | allowed |
| Check completed with findings | 1 | blocked |
| Check partial, failed, blocked or cancelled, including a missing Semgrep engine | 2 | blocked |
| Commit made from a temporary index (`git commit -a`, `git commit <path>`) | 2 | blocked |

"Allowed" is not a guarantee: it means the bundled rules reported nothing for the staged content they cover.

Without `--gate`, `check` keeps its usual exit codes (findings 1, anything not completed 2). `--gate` cannot be combined with `--dependencies`.

## Things to know

- **Stage first, then commit.** The check reads the repository's own index. `git commit -a` and `git commit <path>` commit from a temporary index instead, so the hook blocks them rather than check the wrong content. Use `git add`, then `git commit`.
- **Semgrep must be available** to the CLI the hook calls (bundled with the packaged install, or `semgrep` on `PATH` for a source checkout). Without it the commit is blocked.
- **Each check stores a run** under `.security-gate/` in the repository. Add `.security-gate/` to `.gitignore`. To see the full result of a blocked commit, run `security-gate report --run RUN_ID` with the id from the summary.
- **Other git clients** (IDEs, GUIs) run the hook too, with whatever `PATH` they have.

## If you already have a pre-commit hook or a hooks manager

`install` will not touch a hook it did not create, and will not write into a `core.hooksPath` directory. Add the gate yourself as one step of your existing hook, Husky, Lefthook or pre-commit configuration:

```sh
security-gate check --scope staged --gate >/dev/null || exit 1
```

The JSON result goes to stdout (discarded above); the summary goes to stderr. If `security-gate` is not on `PATH` in your hook environment, call the CLI by absolute path with `node`.
