// A tiny "bank website" that asks visitors for their trade credentials, using
//   - the BTN verifier test kit as its OpenID4VP verifier (server to server), and
//   - the BTN web SDK (public/sdk/btn-wallet.js) on its page.
// Any other OpenID4VP 1.0 verifier library could replace the first part; the page stays the same.
//
// Run (with BTN Open Wallet running on :3000 and the demo data seeded):
//   BTN_URL=http://localhost:3000 ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD=... node examples/web-app/server.mjs
// then open http://localhost:4400
import http from 'node:http';

const BTN = (process.env.BTN_URL || 'http://localhost:3000').replace(/\/+$/, '');
const PORT = Number(process.env.PORT || 4400);
let cookie = '';

async function btn(method, path, body) {
  if (!cookie) {
    const r = await fetch(`${BTN}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'BTNOpenWallet' }, body: JSON.stringify({ email: process.env.ADMIN_EMAIL, password: process.env.ADMIN_PASSWORD }) });
    if (!r.ok) throw new Error(`Cannot sign in to BTN Open Wallet (${r.status}). Set ADMIN_EMAIL and ADMIN_PASSWORD.`);
    cookie = r.headers.get('set-cookie').split(';')[0];
  }
  const r = await fetch(`${BTN}${path}`, { method, headers: { cookie, 'content-type': 'application/json', 'x-requested-with': 'BTNOpenWallet' }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json();
  if (!r.ok) throw new Error(j?.error?.message || r.status);
  return j;
}
async function verifierId() {
  const { verifiers } = await btn('GET', '/api/verifier/verifiers');
  return (verifiers.find((v) => v.slug === 'example-bank') || (await btn('POST', '/api/verifier/verifiers', { name: 'Example Bank (web app)', slug: 'example-bank' })).verifier).id;
}

const page = (dcOn) => `<!doctype html><html><head><meta charset="utf-8"><title>Example Bank: invoice financing</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:16px system-ui;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1b2333}button{font:600 15px system-ui;padding:.6rem 1rem;border-radius:8px;border:0;background:#0b6b4f;color:#fff;cursor:pointer}pre{background:#f4f6fa;padding:1rem;border-radius:8px;overflow:auto;font-size:12px}</style>
<script src="${BTN}/sdk/btn-wallet.js"></script></head><body>
<h1>Example Bank</h1><p>Apply for invoice financing. We ask your wallet for your IEC, signing authority and invoice. You choose what to share.</p>
<button id="go">Apply with my wallet</button><div id="share" style="margin-top:1rem"></div><pre id="out" hidden></pre>
<script>
document.getElementById('go').onclick = async () => {
  const r = await fetch('/start', { method: 'POST' }).then((x) => x.json());
  BTNWallet.requestPresentation({
    container: '#share', request: r.links.openid4vp,
    ${dcOn ? "dcApiRequest: r.dcApiRequest, onDigitalCredential: (data) => fetch('/dc-api/' + r.id, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ data }) })," : ''}
    pollUrl: '/status/' + r.id,
    onDone: (res) => { const o = document.getElementById('out'); o.hidden = false; o.textContent = JSON.stringify(res, null, 2); },
  });
};
</script></body></html>`;

http.createServer(async (req, res) => {
  const send = (code, body, type = 'application/json') => { res.writeHead(code, { 'content-type': type }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
  try {
    if (req.method === 'GET' && req.url === '/') return send(200, page(true), 'text/html; charset=utf-8');
    if (req.method === 'POST' && req.url === '/start') {
      const r = await btn('POST', `/api/verifier/verifiers/${await verifierId()}/requests`, { requireShipping: false, formats: ['vc+sd-jwt', 'dc+sd-jwt', 'mso_mdoc', 'ldp_vc', 'jwt_vc_json'] });
      const dc = await btn('GET', `/api/verifier/requests/${r.id}/dc-api-request`).catch(() => null);
      return send(200, { id: r.id, links: r.links, dcApiRequest: dc });
    }
    const st = req.url.match(/^\/status\/([\w-]+)$/);
    if (st) {
      const { request } = await btn('GET', `/api/verifier/requests/${st[1]}`);
      return send(200, { status: request.status, accepted: request.result?.accepted ?? null, decision: request.result?.decision ?? null, shared: request.result?.credentials ? Object.fromEntries(Object.entries(request.result.credentials).map(([k, v]) => [k, v.shared])) : null });
    }
    const dc = req.url.match(/^\/dc-api\/([\w-]+)$/);
    if (dc && req.method === 'POST') {
      let b = ''; for await (const c of req) b += c;
      return send(200, await btn('POST', `/api/verifier/requests/${dc[1]}/dc-api`, JSON.parse(b || '{}')));
    }
    send(404, { error: 'not found' });
  } catch (e) { send(500, { error: e.message }); }
}).listen(PORT, () => console.log(`Example Bank on http://localhost:${PORT} (using BTN Open Wallet at ${BTN})`));
