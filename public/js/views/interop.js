import { get, post } from '../api.js';
import { html, mount, bind, copy, icon } from '../ui.js';

const VERDICT = { yes: ['valid', 'Works with BTN Open Wallet'], partly: ['warn', 'Works in part'], no: ['revoked', 'Does not work yet'] };
const STATUS = { yes: ['valid', 'Yes'], partly: ['warn', 'Partly'], no: ['', 'No'] };
const pillOf = ([cls, text]) => html`<span class="pill ${cls}">${text}</span>`;
const findingsList = (f) => html`<ul class="checks">${f.map((x) => html`<li>${icon(x.ok, x.warn)}<div><b>${x.label}</b><div class="muted small">${x.detail}</div></div></li>`)}</ul>`;

export async function interop(el) {
  const [o, tb] = await Promise.all([get('/api/interop'), get('/interop/webuild')]);
  const snippet = `<script src="${o.sdk}"></script>
<div id="share"></div>
<script>
  BTNWallet.requestPresentation({ container: '#share', request: 'openid4vp://?client_id=…&request_uri=…', pollUrl: '/my/status' });
</script>`;
  mount(el, html`
    <div class="page-head"><div><h1>Interop lab</h1><p class="muted">How BTN Open Wallet works with other wallets, issuers, verifiers and web apps, and a checker for any system you want to connect.</p></div></div>

    <div class="card"><h2>Works with</h2><table><tr><th>Profile or ecosystem</th><th>Supported</th><th>What is in place</th><th>Not yet</th></tr>
      ${o.profiles.map((p) => html`<tr><td><b>${p.name}</b><div class="tiny muted">${p.who}</div></td><td>${pillOf(STATUS[p.status])}</td><td class="small">${p.have || '—'}</td><td class="small muted">${p.missing || '—'}</td></tr>`)}</table>
      <p class="tiny muted">“Supported” means built to the published profile and tested here. Formal certification (OpenID Foundation conformance, EU wallet certification) needs a public deployment and is a separate step.</p></div>

    <div class="card"><h2>WE BUILD interop test bed</h2><p class="small muted">The EU business-wallet pilot's test cases and what BTN Open Wallet has in place for each. ${tb.note}</p>
      <table><tr><th>Case</th><th>What it tests</th><th>How BTN does it</th><th></th></tr>${tb.cases.map((c) => html`<tr><td class="mono" style="white-space:nowrap">${c.id}</td><td class="small">${c.name}</td><td class="small muted">${c.how}</td><td>${pillOf(c.ready ? STATUS.yes : STATUS.no)}</td></tr>`)}</table>
      <p class="tiny muted">Trust and discovery for business wallets: <a href="/catalogue" target="_blank" rel="noopener">credential catalogue</a> · <a href="/trust/lote.json" target="_blank" rel="noopener">List of Trusted Entities (ETSI TS 119 602)</a> · <a href="/.well-known/authzen-configuration" target="_blank" rel="noopener">AuthZEN trust evaluation</a> · <a href="/.well-known/btn-directory" target="_blank" rel="noopener">BTN Directory</a></p></div>

    <div class="grid g2">
      <div class="card"><h2>Check another issuer</h2><p class="small muted">Paste an issuer address or one of its offer links. The wallet reads its public metadata and says what it can receive. Nothing is collected.</p>
        <form data-form="ci"><input name="issuer" required placeholder="https://issuer.example  or  openid-credential-offer://…"><button class="btn primary" type="submit" style="margin-top:.5rem">Check issuer</button></form><div id="ci"></div></div>
      <div class="card"><h2>Check another verifier</h2><p class="small muted">Paste a request link or QR text from a bank or app. The wallet reads it, checks who is asking and says whether it can answer. Nothing is shared.</p>
        <form data-form="cr"><input name="request" required placeholder="openid4vp://…  or  https://…/request"><button class="btn primary" type="submit" style="margin-top:.5rem">Check request</button></form><div id="cr"></div></div>
    </div>

    <div class="grid g2">
      <div class="card"><h2>Cross-checked with independent software</h2>
        <table>${o.crossChecks.map(([what, lib, how]) => html`<tr><td><b>${what}</b></td><td class="small">${lib}</td><td class="small muted">${how}</td></tr>`)}</table>
        <p class="tiny muted">BTN signs and the other library verifies, and the other way round. These run on every change (GitHub Actions, “interop” job) and locally with <span class="mono">npm run interop:check</span>.</p></div>
      <div class="card"><h2>For other wallets and apps</h2><table class="kv small">
        <tr><td>Wallet metadata</td><td class="mono tiny">${o.wallet.authorization_endpoint.replace('/wallet/authorize', '/wallet/metadata')}</td></tr>
        <tr><td>Open a request (OpenID4VP)</td><td class="mono tiny">${o.wallet.authorization_endpoint}?client_id=…&amp;request_uri=…</td></tr>
        <tr><td>Open an offer (OpenID4VCI)</td><td class="mono tiny">${o.wallet.credential_offer_endpoint}?credential_offer_uri=…</td></tr>
        <tr><td>Link schemes accepted</td><td class="small">openid4vp, haip-vp, eudi-openid4vp, mdoc-openid4vp, openid-credential-offer, haip-vci, eudi-openid4ci</td></tr>
        <tr><td>Formats</td><td class="small">${o.wallet.credential_formats_supported.join(', ')}</td></tr>
        <tr><td>Verifier identities</td><td class="small">${o.wallet.client_id_prefixes_supported.join(', ')}</td></tr>
        <tr><td>W3C VC API</td><td class="mono tiny">${o.vcApi}</td></tr></table>
        <h3 style="margin-top:.8rem">Web SDK for websites</h3><div class="codebox tiny">${snippet}</div>
        <div class="row" style="margin-top:.5rem"><button class="btn small" data-act="cp">Copy snippet</button><a class="btn small" href="#/check" target="_blank" rel="noopener">Check any credential</a></div></div>
    </div>`);
  bind(el, {
    cp: () => copy(snippet),
    ci: async (_f, d) => {
      const r = await post('/api/interop/check-issuer', { issuer: d.issuer });
      mount(el.querySelector('#ci'), html`<div style="margin-top:.8rem">${pillOf(VERDICT[r.verdict])} <b>${r.name || r.issuer}</b>
        ${findingsList(r.findings)}
        ${r.configurations.length ? html`<table class="small"><tr><th>Configuration</th><th>Format</th><th>Can receive</th></tr>${r.configurations.map((c) => html`<tr><td class="mono tiny">${c.id}</td><td>${c.format}</td><td>${icon(c.canReceive)} <span class="tiny muted">${c.reasons.join('; ')}</span></td></tr>`)}</table>` : ''}</div>`);
    },
    cr: async (_f, d) => {
      const r = await post('/api/interop/check-request', { request: d.request });
      mount(el.querySelector('#cr'), html`<div style="margin-top:.8rem">${pillOf(VERDICT[r.verdict])} <b>${r.verifier || ''}</b>
        ${findingsList(r.findings)}
        ${r.queries.length ? html`<table class="small"><tr><th>Asks for</th><th>Accepted as</th><th>Can answer</th></tr>${r.queries.map((q) => html`<tr><td>${q.id}${q.required ? '' : html` <span class="tiny muted">(optional)</span>`}</td>
          <td class="small">${q.alternatives.map((a) => `${a.type || '?'} (${a.format || 'any format'})`).join(' or ')}</td><td>${icon(q.canAnswer)} <span class="tiny muted">${q.alternatives.flatMap((a) => a.reasons).join('; ')}</span></td></tr>`)}</table>` : ''}</div>`);
    },
  });
}
