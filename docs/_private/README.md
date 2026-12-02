# Local-only notes (`docs/_private/`)

This folder is **gitignored as a whole** except for this `README.md`. Put any maintainer-only drafts here (demo scripts, pitch notes, submission copies, etc.): they will **not** be pushed to GitHub.

Use normal Markdown filenames; no need to match old paths from the public tree.

## Personal demo site (`demo-site/`)

The static landing page (Vercel-ready HTML/CSS, optional HeyGen embed) lives in **`docs/_private/demo-site/`**. It is for **local or personal deploys only** — not part of the public repository.

- **Preview locally:** `cd docs/_private/demo-site && python3 -m http.server 8080` then open `http://localhost:8080`
- **Vercel:** link or deploy from that directory on your own account; `.vercel/` in that folder stays local (see `demo-site/.gitignore`). Because this folder is **not in Git**, a Vercel project connected only to GitHub will **not** pick up HTML edits — run `vercel` / `vercel --prod` from `docs/_private/demo-site` after local changes, or attach this folder as the deployment root in the Vercel UI.

## HyperFrames demo compositions (`demo-hyperframes/`)

HTML/GSAP compositions used to build or iterate the demo video live under **`docs/_private/demo-hyperframes/`** (e.g. `security-gate-demo/`, `security-gate-video/`). They are **not** part of the public repo.

- From a project folder: `npx hyperframes preview` / `npx hyperframes render` (see each folder’s `package.json`).
