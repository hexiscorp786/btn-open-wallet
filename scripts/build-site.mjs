// Builds a small static documentation website from README.md and docs/*.md into ./_site (used by GitHub Pages).
// Run: npm run build:site
import fs from 'node:fs';
import path from 'node:path';
import { marked } from 'marked';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const out = path.join(root, '_site');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

const pages = [
  ['overview', 'Overview', 'README.md'],
  ['protocols', 'Open protocols', 'docs/PROTOCOLS.md'],
  ['interoperability', 'Interoperability', 'docs/INTEROPERABILITY.md'],
  ['security-architecture', 'Security and quantum safety', 'docs/SECURITY-ARCHITECTURE.md'],
  ['pq-standards', 'Post-quantum standards by country', 'docs/PQ-STANDARDS.md'],
  ['plugins', 'Plugins for web apps', 'docs/PLUGINS.md'],
  ['webuild-alignment', 'WE BUILD alignment', 'docs/WEBUILD-ALIGNMENT.md'],
  ['standards', 'How standards are used', 'docs/STANDARDS.md'],
  ['consent-and-sharing', 'Consent and sharing', 'docs/CONSENT-AND-SHARING.md'],
  ['btn-events', 'BTN events and registry', 'docs/BTN-EVENTS.md'],
  ['wallet-to-wallet', 'Wallet to wallet', 'docs/WALLET-TO-WALLET.md'],
  ['eu-interoperability', 'EU wallets', 'docs/EU-INTEROPERABILITY.md'],
  ['flows', 'Flows', 'docs/FLOWS.md'],
  ['architecture', 'Architecture', 'docs/ARCHITECTURE.md'],
  ['developer-guide', 'Developer guide', 'docs/DEVELOPER-GUIDE.md'],
  ['api', 'API', 'docs/API.md'],
  ['deployment', 'Deployment', 'docs/DEPLOYMENT.md'],
  ['github', 'On GitHub', 'docs/GITHUB.md'],
];
const slugOf = Object.fromEntries(pages.map(([s, , f]) => [path.basename(f).toLowerCase(), s]));
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const renderer = new marked.Renderer();
renderer.code = ({ text, lang }) => lang === 'mermaid' ? `<pre class="mermaid">${esc(text)}</pre>` : `<pre><code>${esc(text)}</code></pre>`;
const slug = (t) => t.toLowerCase().replace(/<[^>]+>/g, '').replace(/`/g, '').replace(/[^\p{L}\p{N} _-]/gu, '').trim().replace(/ /g, '-');
renderer.heading = function ({ tokens, depth }) { const text = this.parser.parseInline(tokens); return `<h${depth} id="${slug(text)}">${text}</h${depth}>`; };
marked.use({ renderer, gfm: true });

const nav = (cur) => `<a href="index.html">Home</a>${pages.map(([s, t]) => `<a href="${s}.html"${s === cur ? ' class="on"' : ''}>${t}</a>`).join('')}`;
const css = `body{margin:0;font:16px/1.6 system-ui,sans-serif;color:#1c2733;background:#f5f7fa}
header{background:#0f2747;color:#fff;padding:14px 24px;font-weight:600}
nav{display:flex;flex-wrap:wrap;gap:4px 18px;padding:10px 24px;background:#fff;border-bottom:1px solid #dde3ea}
nav a{color:#34506f;text-decoration:none;padding:4px 0}nav a.on{color:#0f2747;font-weight:700;border-bottom:2px solid #0f2747}
main{max-width:920px;margin:24px auto;padding:0 20px 60px;background:#fff;border:1px solid #dde3ea;border-radius:8px;padding:8px 32px 40px}
table{border-collapse:collapse;width:100%;font-size:14px;display:block;overflow-x:auto}th,td{border:1px solid #dde3ea;padding:6px 10px;text-align:left;vertical-align:top}th{background:#eef2f6}
code{background:#eef2f6;padding:1px 5px;border-radius:4px;font-size:90%}pre{background:#0f2747;color:#e8eef5;padding:14px;border-radius:6px;overflow:auto}pre code{background:none;padding:0;color:inherit}
pre.mermaid{background:#fff;color:#1c2733;border:1px solid #dde3ea}a{color:#1b5fa8}`;

for (const [slug, title, file] of pages) {
  let md = fs.readFileSync(path.join(root, file), 'utf8');
  // rewrite links between docs to the built pages
  md = md.replace(/\]\((?:\.\/|docs\/)?([A-Za-z-]+\.md)(#[^)]*)?\)/g, (m, f, h) => slugOf[f.toLowerCase()] ? `](${slugOf[f.toLowerCase()]}.html${h || ''})` : m);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} · BTN Open Wallet</title><style>${css}</style></head><body><header>BTN Open Wallet · open wallet for verifiable trade credentials</header><nav>${nav(slug)}</nav><main>${marked.parse(md)}</main><script type="module">import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';mermaid.initialize({startOnLoad:true,securityLevel:'strict'});</script></body></html>`;
  fs.writeFileSync(path.join(out, `${slug}.html`), html);
}
fs.writeFileSync(path.join(out, '.nojekyll'), '');

// Landing page (site/): copied as is; {{REPO_URL}} becomes the GitHub repository
// (GITHUB_REPOSITORY is set by GitHub Actions; REPO_URL can override it).
const repo = process.env.REPO_URL || (process.env.GITHUB_REPOSITORY ? `https://github.com/${process.env.GITHUB_REPOSITORY}` : 'https://github.com/your-org/btn-open-wallet');
const copyDir = (from, to) => {
  fs.mkdirSync(to, { recursive: true });
  for (const e of fs.readdirSync(from, { withFileTypes: true })) {
    const a = path.join(from, e.name); const b = path.join(to, e.name);
    if (e.isDirectory()) copyDir(a, b);
    else if (e.name.endsWith('.html')) fs.writeFileSync(b, fs.readFileSync(a, 'utf8').replaceAll('{{REPO_URL}}', repo));
    else fs.copyFileSync(a, b);
  }
};
if (fs.existsSync(path.join(root, 'site'))) copyDir(path.join(root, 'site'), out);
else fs.copyFileSync(path.join(out, 'overview.html'), path.join(out, 'index.html'));
console.log(`Landing page linked to ${repo}`);
console.log(`Built ${pages.length} pages into ${path.relative(process.cwd(), out) || '_site'}`);
