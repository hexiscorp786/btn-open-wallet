import { get, post } from '../api.js';
import { html, mount, bind, toast, copy, modal, pill, checksList, fmtTime, title, icon, short } from '../ui.js';
import { typeLabel } from '../state.js';

let pollTimer = null;
let currentVerifier = null;

const LABEL = { iec: 'IEC DIA', dsa: 'DSA', invoice: 'Invoice VC', shipping: 'Shipping Bill VC' };

export function resultView(r) {
  const res = r.result;
  if (!res) return html`<p class="muted">Waiting for the wallet to answer…</p>`;
  if (res.kind === 'login') return html`<div class="banner ${res.accepted ? 'ok' : 'bad'}"><b>${res.accepted ? 'Signed in with a wallet (SIOPv2)' : 'Sign-in not accepted'}</b><br><span class="mono small">${res.subject || ''}</span></div>${checksList(res.checks)}`;
  const creds = Object.entries(res.credentials);
  const pr = res.protocol;
  return html`
    ${pr ? html`<p class="tiny muted">OpenID4VP · verifier ID <span class="mono">${pr.clientId}</span> · ${pr.legacyPE ? 'Presentation Exchange' : 'DCQL'} · answer ${pr.encrypted ? 'encrypted (direct_post.jwt)' : 'direct_post'} · formats: ${Object.entries(pr.formats || {}).map(([k, f]) => `${k}=${f}`).join(', ')}${pr.transaction ? ` · transaction: ${pr.transaction.product}` : ''}</p>` : ''}
    <div class="banner ${res.accepted ? 'ok' : 'bad'}"><b>${res.accepted ? 'All checks passed: ready for credit review' : 'Not accepted'}</b><br>
      <span class="small">${res.accepted ? 'The credentials are genuine, current, from trusted issuers, and the signer is authorised. The credit decision stays with the bank.' : 'One or more checks failed. See the red items below.'}</span></div>
    ${(res.events || []).length ? html`<div class="banner warn"><b>Update from the exporter’s wallet</b>${res.events.map((e) => html`<div class="small">${fmtTime(e.at)}: ${title(e.type || '')} is now <b>${e.status || e.event}</b>. ${e.message || ''}</div>`)}<div class="small">Re-check before relying on this credential.</div></div>` : ''}
    <div class="card"><h2>Who is applying, and who is signing</h2>
      <table class="kv">${res.credentials.iec?.shared ? html`<tr><td>Exporter</td><td>${res.credentials.iec.shared.legalName} · IEC ${res.credentials.iec.shared.iec} (${res.credentials.iec.shared.status})</td></tr>` : ''}
      ${res.credentials.dsa?.shared ? html`<tr><td>Signer</td><td>${res.credentials.dsa.shared.delegateName}, authorised for ${[].concat(res.credentials.dsa.shared.scope || []).join(', ')}</td></tr>` : ''}
      ${res.credentials.invoice?.shared?.invoiceNumber ? html`<tr><td>Invoice</td><td>${res.credentials.invoice.shared.invoiceNumber} · ${res.credentials.invoice.shared.currency} ${res.credentials.invoice.shared.invoiceValue} · buyer ${res.credentials.invoice.shared.buyerName} (version ${res.credentials.invoice.shared.version})</td></tr>` : ''}
      ${res.credentials.shipping?.shared?.shippingBillNumber ? html`<tr><td>Shipping bill</td><td>${res.credentials.shipping.shared.shippingBillNumber} · stage ${title(res.credentials.shipping.shared.stage)}</td></tr>` : ''}</table></div>
    ${res.consent ? html`<div class="card"><h2>Consent given by the exporter</h2><table class="kv small">
      <tr><td>Type</td><td>${{ one_time: 'Just this once', time_bound: 'For a set period', standing: 'Standing permission' }[res.consent.type] || res.consent.type}${res.consent.revoked ? html` <span class="pill revoked">withdrawn</span>` : ''}</td></tr>
      <tr><td>Valid</td><td>${fmtTime(res.consent.validFrom)} to ${fmtTime(res.consent.validUntil)}</td></tr>${res.consent.maxUses && res.consent.type === 'standing' ? html`<tr><td>Repeat requests allowed</td><td>${res.consent.maxUses}</td></tr>` : ''}
      <tr><td>Keep data for</td><td>${res.consent.retentionDays} days</td></tr><tr><td>Onward sharing</td><td>${res.consent.thirdPartySharing ? 'allowed' : 'not allowed'}</td></tr><tr><td>Outside India</td><td>${res.consent.crossBorderTransfer ? 'allowed' : 'not allowed'}</td></tr>
      <tr><td>Signed by</td><td class="mono tiny">${res.consent.grantedBy?.did || ''}</td></tr></table>
      <div class="row" style="margin-top:.5rem"><button class="btn small" data-act="cstatus" data-id="${r.id}">Check with BTN Consent Registry</button><span class="small" id="cst-${r.id}"></span></div></div>` : ''}
    ${res.accepted && res.docKey ? html`<div class="card"><h2>Financing decision</h2><p class="small muted">Each decision is a signed event in the BTN registry. Sanctioning keeps the invoice locked against other financiers; declining or closing releases it.</p>
      <div class="row">${['sanctioned', 'disbursed', 'repaid', 'closed', 'declined'].map((d) => html`<button class="btn small ${d === 'declined' ? 'danger' : ''}" data-act="decide" data-id="${r.id}" data-d="${d}">${title(d)}</button>`)}</div>
      ${(res.decisions || []).length ? html`<div class="timeline">${res.decisions.map((d) => html`<div class="v"><b>${title(d.decision)}</b> <span class="tiny muted">${fmtTime(d.at)} · registry ${d.delivered ? (d.registry?.state || 'recorded') : 'not reached'}</span></div>`)}</div>` : ''}</div>` : ''}
    <div class="card"><h2>Checks across the credentials</h2>${checksList(res.cross)}</div>
    <div class="grid g2">${creds.map(([id, c]) => html`<div class="card"><div class="row"><h3 class="sp">${LABEL[id] || typeLabel(c.type)}</h3>${c.presented ? pill(c.ok ? 'valid' : 'invalid', c.ok ? 'passed' : 'failed') : html`<span class="pill">${c.required ? 'missing' : 'not asked'}</span>`}</div>
      ${c.presented ? html`${c.issuer ? html`<p class="tiny muted">Issued by ${c.issuerName || ''} <span class="mono">${short(c.issuer, 30)}</span></p>` : ''}${checksList(c.checks)}` : ''}</div>`)}</div>`;
}

export async function verifierConsole(el, ctx) {
  clearInterval(pollTimer);
  const { verifiers } = await get('/api/verifier/verifiers');
  if (!currentVerifier || !verifiers.find((v) => v.id === currentVerifier)) currentVerifier = verifiers[0]?.id || null;
  const v = verifiers.find((x) => x.id === currentVerifier);
  const { requests } = v ? await get(`/api/verifier/verifiers/${v.id}/requests`) : { requests: [] };
  mount(el, html`
    <div class="page-head"><div><h1>Bank / verifier console <span class="pill warn">test kit</span></h1>
      <p class="muted">This plays the separate financing interface. It asks the exporter’s wallet for the four credentials, verifies them and runs the financing checks. It collects credentials from BTN Open Wallet or any other compliant wallet.</p></div>
      <button class="btn" data-act="newv">New bank</button></div>
    ${v ? html`<div class="card"><div class="row"><div class="sp"><h2>${v.name}</h2><p class="mono small">${v.did}</p></div></div>
      <form data-form="mk"><div class="grid g2"><label>Purpose shown to the exporter<input name="purpose" value="Recourse invoice financing"></label>
      <div><label class="check" style="margin-top:2rem"><input type="checkbox" name="shipping">Require a Shipping Bill VC <span class="muted small">(post-shipment financing)</span></label>
      <label class="check"><input type="checkbox" name="notify" checked>Ask to be told if a credential changes later</label></div>
      <label>Consent asked for<select name="consentType"><option value="one_time">Just this once</option><option value="time_bound" selected>For a set period</option><option value="standing">Standing permission (repeat requests)</option></select></label>
      <div class="grid g2"><label>Period (days)<input type="number" name="periodDays" value="90" min="1" max="365"></label><label>Repeat requests <span class="hint">(standing)</span><input type="number" name="maxUses" value="12" min="1" max="100"></label></div></div>
      <details style="margin-top:.6rem"><summary class="small">Protocol options (OpenID4VP 1.0)</summary><div class="grid g2" style="margin-top:.5rem">
        <fieldset><legend>Formats accepted</legend>${[['vc+sd-jwt', 'W3C VC SD-JWT'], ['dc+sd-jwt', 'IETF SD-JWT VC (HAIP)'], ['jwt_vc_json', 'JWT VC'], ['ldp_vc', 'JSON-LD VC'], ['mso_mdoc', 'ISO mdoc']].map(([k, l]) => html`<label class="check lite"><input type="checkbox" name="fmt_${k}" ${k === 'vc+sd-jwt' ? 'checked' : ''}>${l}</label>`)}</fieldset>
        <div><label>Verifier identity (client_id prefix)<select name="clientIdPrefix"><option value="decentralized_identifier">DID (decentralized_identifier)</option><option value="x509_san_dns">X.509 certificate, DNS name (x509_san_dns)</option><option value="x509_hash">X.509 certificate hash (x509_hash)</option><option value="openid_federation">OpenID Federation trust chain (openid_federation)</option><option value="redirect_uri">None, unsigned (redirect_uri)</option></select></label>
        <label>Answer<select name="responseMode"><option value="direct_post">direct_post</option><option value="direct_post.jwt">Encrypted to the bank (direct_post.jwt)</option></select></label>
        <label class="check"><input type="checkbox" name="tx">Ask the exporter to sign the financing application (transaction data)</label>
        <label class="check"><input type="checkbox" name="pe">Older wallets: Presentation Exchange instead of DCQL</label>
        <label class="check"><input type="checkbox" name="post">request_uri_method=post (wallet nonce)</label>
        <label class="check"><input type="checkbox" name="same">Same device: send the person back to this page after sharing (redirect_uri)</label></div></div></details>
      <div class="row" style="margin-top:.8rem"><button class="btn primary" type="submit">Create a financing request</button><button class="btn" type="button" data-act="login">Ask a wallet to sign in (SIOPv2)</button></div></form></div>
      <div id="live"></div>
      <div class="card scroll"><h2>Earlier requests</h2>${requests.length ? html`<table><tr><th>When</th><th>Purpose</th><th>Status</th><th></th></tr>${requests.map((r) => html`<tr><td>${fmtTime(r.created_at)}</td><td>${r.purpose}</td><td>${pill(r.status)}</td><td><button class="btn small" data-act="open" data-id="${r.id}">View</button></td></tr>`)}</table>` : html`<div class="empty">No requests yet.</div>`}</div>`
      : html`<div class="card empty">No bank created yet.</div>`}`);

  async function watch(id) {
    clearInterval(pollTimer);
    const draw = async () => {
      const { request: r } = await get(`/api/verifier/requests/${id}`);
      const box = el.querySelector('#live');
      if (!box) { clearInterval(pollTimer); return; }
      mount(box, html`<div class="card"><div class="row"><h2 class="sp">Request ${id.slice(0, 8)}</h2>${pill(r.status)}</div>${resultView(r)}</div>`);
      if (r.status !== 'pending') clearInterval(pollTimer);
    };
    await draw();
    pollTimer = setInterval(draw, 2500);
  }

  bind(el, {
    newv: () => {
      const m = modal(html`<h2>New bank / verifier</h2><form id="nv"><label>Name<input name="name" required></label><label>Short name<input name="slug" required pattern="[a-z0-9][a-z0-9-]{1,40}"></label>
        <div class="row end"><button class="btn" type="button" data-close-btn>Cancel</button><button class="btn primary" type="submit">Create</button></div></form>`);
      m.el.querySelector('#nv').onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target); try { const r = await post('/api/verifier/verifiers', { name: f.get('name'), slug: f.get('slug') }); currentVerifier = r.verifier.id; m.close(); verifierConsole(el); } catch (err) { toast(err.message, 'bad'); } };
    },
    open: (t) => watch(t.dataset.id),
    decide: async (t) => { const x = await post(`/api/verifier/requests/${t.dataset.id}/decision`, { decision: t.dataset.d }); toast(`Recorded: ${t.dataset.d}${x.registry?.state ? ` (registry: ${x.registry.state})` : ''}`, 'ok'); watch(t.dataset.id); },
    cstatus: async (t) => { const x = await get(`/api/verifier/requests/${t.dataset.id}/consent-status`); const s = el.querySelector(`#cst-${t.dataset.id}`); if (s) s.textContent = `Registry says: ${x.status}${x.maxUses ? ` (${x.useCount}/${x.maxUses} used)` : ''}`; },
    mk: async (_f, d) => {
      const formats = ['vc+sd-jwt', 'dc+sd-jwt', 'jwt_vc_json', 'ldp_vc', 'mso_mdoc'].filter((f) => d[`fmt_${f}`]);
      const r = await post(`/api/verifier/verifiers/${v.id}/requests`, { purpose: d.purpose, requireShipping: !!d.shipping, notify: !!d.notify, consentType: d.consentType, periodDays: Number(d.periodDays), maxUses: d.consentType === 'standing' ? Number(d.maxUses) : undefined,
        formats: formats.length ? formats : undefined, clientIdPrefix: d.clientIdPrefix, responseMode: d.responseMode, transactionData: !!d.tx, legacyPE: !!d.pe, requestUriMethod: d.post ? 'post' : 'get', sameDevice: !!d.same });
      showRequest(r);
    },
    login: async () => showRequest(await post(`/api/verifier/verifiers/${v.id}/requests`, { kind: 'login' })),
  });
  const back = ctx?.query?.get?.('request');
  if (back) watch(back);
  async function showRequest(r) {
    {
      const q = await get(`/api/qr?text=${encodeURIComponent(r.walletLink)}`);
      const m = modal(html`<h2>Request created</h2><p class="small muted">In real life the bank shows this QR code on its screen or sends the link. The exporter opens it in their wallet, sees who is asking, and chooses what to share. This page updates when they answer.</p>
        <img class="qr" alt="QR code" src="${q.dataUrl}"><div class="codebox">${r.walletLink}</div>
        ${r.links ? html`<details style="margin-top:.5rem"><summary class="small">Links for other wallets (EU, mdoc, any OpenID4VP wallet)</summary><table class="kv small">
          ${[['openid4vp', 'Any OpenID4VP 1.0 wallet app'], ['haip', 'HAIP wallets (haip-vp://)'], ['eudi', 'EU reference wallet (eudi-openid4vp://)'], ['mdoc', 'mdoc wallets (mdoc-openid4vp://)'], ['btnWebWallet', 'BTN web wallet (https, same device)']].map(([k, l]) => html`<tr><td>${l}</td><td><div class="codebox tiny">${r.links[k]}</div></td></tr>`)}</table></details>` : ''}
        <form id="push" class="row" style="margin-top:.6rem"><input name="did" placeholder="or push to a wallet's inbox: did:web:…:wallets:…" style="flex:1"><button class="btn small" type="submit">Send to wallet</button></form>
        <div class="row end" style="margin-top:.8rem"><button class="btn" data-act="cp">Copy link</button><a class="btn" href="${r.walletLink}" target="_blank" rel="noopener">Open in a wallet tab</a><button class="btn primary" data-close-btn>Close</button></div>`);
      m.el.querySelector('[data-act=cp]').onclick = () => copy(r.walletLink);
      m.el.querySelector('#push').onsubmit = async (e) => { e.preventDefault(); try { const x = await post(`/api/verifier/requests/${r.id}/send-to-wallet`, { walletDid: e.target.did.value.trim() }); toast(x.status === 'answered_auto' ? 'Answered automatically under a standing permission' : 'Delivered to the wallet inbox', 'ok'); } catch (err) { toast(err.message, 'bad'); } };
      // W3C Digital Credentials API: a browser/OS wallet answers in this page (when the browser supports it)
      if (window.DigitalCredential && navigator.credentials?.get) {
        const b = document.createElement('button'); b.className = 'btn'; b.textContent = 'Ask a browser wallet (Digital Credentials API)';
        m.el.querySelector('.row.end').prepend(b);
        b.onclick = async () => {
          try {
            const req = await get(`/api/verifier/requests/${r.id}/dc-api-request`);
            const cred = await navigator.credentials.get({ mediation: 'required', digital: { requests: [req] } });
            await post(`/api/verifier/requests/${r.id}/dc-api`, { data: cred.data });
            toast('Answer received from the browser wallet', 'ok');
          } catch (err) { toast(`Browser wallet: ${err.message}`, 'bad'); }
        };
      }
      watch(r.id);
    }
  }
}
