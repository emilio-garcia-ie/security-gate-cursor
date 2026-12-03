# Tier 3: deep AI review with DeepSec

Tier 3 runs [DeepSec](https://github.com/vercel-labs/deepsec), an AI agent that
reads source files and investigates them for vulnerabilities. It is off until a
project opts in, and every review needs your approval in your own terminal.

> **Status: experimental.** The gating below is covered by automated tests that
> use a stand-in for `pnpm`. Security Gate has not validated a real DeepSec
> review. Treat the first one as a trial, on a few files.

## What must be true before a review starts

| Check | Who controls it |
| --- | --- |
| `.security-gate.json` sets `external_ai` to `true` | You, in the repository |
| `.deepsec/pnpm-lock.yaml` resolves `deepsec@2.3.16` with the reviewed registry hash, and no other DeepSec version | You, by running init |
| A one-time receipt for these exact files, their current contents, the provider and its hosts, at most 15 minutes old | You, in your terminal |

If any check fails, nothing runs. Editing a listed file after you approve
invalidates the receipt. The agent cannot create a receipt:
`security-gate authorize` refuses to work without an interactive terminal.

## One-time setup

1. Use Node 22 or later and install pnpm.
2. From the project root, run DeepSec's wizard yourself. It collects your
   provider credentials, which Security Gate never sees:

   ```bash
   npx deepsec@2.3.16 init --max-cost-usd 20
   ```

   The wizard also scans and reviews the whole repository. Keep the cost cap, or
   stop it once `.deepsec/` exists.
3. Opt the project in by adding `.security-gate.json` at its root:

   ```json
   { "schema_version": 1, "advanced_actions": { "dynamic": false, "external_ai": true, "lab": false } }
   ```

## Each review

1. Choose the files, up to 50 per review. Approve them in your own terminal:

   ```bash
   security-gate authorize --kind external-ai --files src/auth.js,src/session.js --provider anthropic --network api.anthropic.com
   ```

   Read the disclosure, type `AUTHORIZE`, and copy the `receipt_id`.
2. Ask the agent to run the review with that receipt. It calls `deepsec_review`
   with `action: "scan"` and the same `files`, `provider`, `network` and
   `receipt_id`.
3. The tool starts DeepSec on only those files and returns a `run_id`. It never
   returns a pass or fail verdict.
4. Check progress with `action: "status"` and the `run_id`. The review is
   stopped after `max_minutes` (default 60, at most 120); cancel sooner with
   `security_gate_cancel`.
5. When it ends, `action: "export"` writes readable findings to
   `.deepsec/findings/`, and `action: "report"` lists them.

`dryRun: true` shows the exact command without spending the receipt.

## What you are agreeing to

- **Source leaves your machine.** The listed files go to the AI provider you
  configured in DeepSec. The provider and hosts in the receipt are your
  declaration; Security Gate cannot enforce where DeepSec connects.
- **Cost.** The provider bills you. DeepSec's review step has no spending cap of
  its own, so the file list and the time limit are the only bounds.
- **An agent with shell access.** DeepSec describes itself as a coding agent
  with full shell access where it runs. Do not point it at code you do not
  trust.

## Known limits

- The pinned version and hash are checked in the scaffold's lockfile. The
  installed files are not re-hashed, and DeepSec's own dependencies are not
  pinned by Security Gate.
- Provider keys named in the server's environment (`AI_GATEWAY_API_KEY`,
  `VERCEL_OIDC_TOKEN`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
  `ANTHROPIC_BASE_URL`, `OPENAI_API_KEY`) are passed to an authorized DeepSec
  job and to nothing else. Keys in `.deepsec/.env.local` are read by DeepSec
  directly.
- A review ends when the editor closes the Security Gate server. DeepSec
  resumes where it stopped on the next authorized review of the same files.
- Exit code 1 from DeepSec means it produced findings, so the job shows as
  `failed` with a note saying so. Read the note, not the state.
