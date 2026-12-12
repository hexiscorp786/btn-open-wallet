# Publishing BTN Open Wallet on GitHub

This repository is ready to be a public GitHub project with a website, automated tests and one-click deploys.

## 1. Create the repository
1. On GitHub: **New repository**, name it `btn-open-wallet`, public, no template.
2. Upload the contents of this folder (or `git init`, `git add .`, `git commit`, `git push`).
3. Settings → General: add a description ("Open wallet for verifiable trade credentials") and topics: `verifiable-credentials`, `openid4vc`, `sd-jwt`, `did`, `trade-finance`, `digital-public-infrastructure`.

## 2. Turn on the website (GitHub Pages)
1. Settings → **Pages** → Source: **GitHub Actions**.
2. The workflow `.github/workflows/pages.yml` builds the site on every push to `main` that touches `docs/`, `site/`, `README.md` or `scripts/`.
3. The site is at `https://<owner>.github.io/btn-open-wallet/`:
   - `index.html`: the landing page (`site/index.html`), with links filled in from the repository name automatically,
   - one page per document in `docs/`, with diagrams.

## 3. Automated checks
`.github/workflows/ci.yml` runs on every push and pull request: install, the full test suite (embedded database and real PostgreSQL), and a syntax check of every file. Protect `main` (Settings → Branches) so a pull request needs green checks and one review.

## 4. One-click deploy
The landing page and README carry a **Deploy to Render** button that reads `render.yaml` (web service + PostgreSQL). Set `PUBLIC_URL` to the final HTTPS address before first start: DIDs are derived from it.

## 5. Releases
Tag versions (`v1.0.0`, `v1.1.0` …). Each release note should list: new protocols or formats, database migrations added (they run automatically on start), and any setting that changed.

## 6. Community files already included
`LICENSE` (Apache-2.0), `CONTRIBUTING.md`, `SECURITY.md` (report vulnerabilities privately), issue templates (bug, standards gap), pull request template.

## 7. What a newcomer reads, in order
1. Landing page → 2. `README.md` → 3. `docs/PROTOCOLS.md` (what is supported) → 4. `docs/FLOWS.md` (how it works) → 5. `docs/DEVELOPER-GUIDE.md` (how to change it) → 6. `docs/API.md` and `docs/openapi.yaml`.
