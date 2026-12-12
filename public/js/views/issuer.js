import { get, post } from '../api.js';
import { html, raw, mount, bind, toast, copy, modal, pill, fmtTime, short, title, esc } from '../ui.js';
import { typeLabel } from '../state.js';

let types = [];
let current = null; // selected issuer id

const today = (plus = 0) => new Date(Date.now() + plus * 86400000).toISOString().slice(0, 10);
const samples = (iec = 'DEMO123456') => ({
  IECDIACredential: { iec, legalName: 'Demo Exports Pvt Ltd', constitution: 'Private Limited', gstin: '24ABCDE1234F1Z5', registeredAddress: 'Surat, Gujarat', status: 'Active' },
  DSACredential: { iec, delegateName: 'Demo Signer', delegateDesignation: 'Finance Manager', scope: ['invoice', 'financing'], signingLimitInr: 100000000 },
  InvoiceCredential: { invoiceNumber: `INV-${new Date().getFullYear()}-001`, invoiceDate: today(-10), sellerIec: iec, sellerName: 'Demo Exports Pvt Ltd', buyerName: 'Acme Imports LLC', buyerCountry: 'US', currency: 'USD', invoiceValue: 50000, incoterm: 'FOB', paymentTerms: '60 days', dueDate: today(50), goodsDescription: 'Cotton fabric', hsCode: '5208' },
  ShippingBillCredential: { shippingBillNumber: 'SB-7788', shippingBillDate: today(-6), portCode: 'INNSA1', iec, invoiceRefs: [{ invoiceNumber: `INV-${new Date().getFullYear()}-001`, invoiceDate: today(-10) }], stage: 'let_export_order', fobValue: 50000, currency: 'USD', version: 1 },
  CreditNoteCredential: { noteNumber: 'CN-001', noteDate: today(-2), sellerIec: iec, refersToInvoice: { invoiceNumber: `INV-${new Date().getFullYear()}-001`, invoiceDate: today(-10) }, amount: 2000, currency: 'USD', reason: 'Quality allowance' },
  DebitNoteCredential: { noteNumber: 'DN-001', noteDate: today(-1), sellerIec: iec, refersToInvoice: { invoiceNumber: `INV-${new Date().getFullYear()}-001`, invoiceDate: today(-10) }, amount: 500, currency: 'USD', reason: 'Additional freight' },
  IRMCredential: { irmNumber: 'IRM-0001', iec, remittanceDate: today(), amount: 50000, currency: 'USD', bankName: 'Demo Authorised Dealer Bank', payerName: 'Acme Imports LLC', invoiceRefs: [{ invoiceNumber: `INV-${new Date().getFullYear()}-001` }] },
});

// ---------- schema-driven form ----------
const AUTO = new Set(['version', 'supersedes']);
function field(name, s, path, value, required) {
  const label = `${title(name)}${required ? ' *' : ''}`;
  if (s.enum) return html`<label>${label}<select data-path="${path}" data-t="string">${!required ? html`<option value=""></option>` : ''}${s.enum.map((o) => html`<option ${o === value ? 'selected' : ''}>${o}</option>`)}</select></label>`;
  if (s.type === 'array' && s.items?.enum) return html`<fieldset><legend>${label}</legend>${s.items.enum.map((o) => html`<label class="check"><input type="checkbox" data-path="${path}[]" value="${o}" ${[].concat(value || []).includes(o) ? 'checked' : ''}>${o}</label>`)}</fieldset>`;
  if (s.type === 'array' && s.items?.type === 'object') {
    const rows = [].concat(value && value.length ? value : [{}]);
    return html`<fieldset data-rep="${path}"><legend>${label}</legend><div data-rows>${rows.map((r, i) => rowHtml(s.items, path, i, r))}</div><button class="btn small" type="button" data-act="addrow" data-path="${path}">+ Add another</button></fieldset>`;
  }
  if (s.type === 'object') return html`<fieldset><legend>${label}</legend>${Object.entries(s.properties || {}).map(([k, v]) => field(k, v, `${path}.${k}`, value?.[k], (s.required || []).includes(k)))}</fieldset>`;
  const t = s.type === 'number' || s.type === 'integer' ? 'number' : s.format === 'date' ? 'date' : 'text';
  return html`<label>${label}<input type="${t}" ${t === 'number' ? 'step="any"' : ''} data-path="${path}" data-t="${t === 'number' ? 'number' : 'string'}" value="${value ?? ''}"></label>`;
}
const rowHtml = (itemSchema, path, i, vals) => html`<div class="grid g2" data-row>${Object.entries(itemSchema.properties || {}).map(([k, v]) => field(k, v, `${path}.${i}.${k}`, vals?.[k], (itemSchema.required || []).includes(k)))}</div>`;
function formFor(typeRow, values) {
  const s = typeRow.subject_schema;
  return html`${Object.entries(s.properties || {}).filter(([k]) => !AUTO.has(k)).map(([k, v]) => field(k, v, k, values?.[k], (s.required || []).includes(k)))}`;
}
function collect(root) {
  const out = {};
  const setPath = (path, v) => {
    const keys = path.replace(/\[\]$/, '').split('.');
    let o = out;
    keys.forEach((k, i) => {
      if (i === keys.length - 1) { o[k] = v; return; }
      if (o[k] === undefined) o[k] = /^\d+$/.test(keys[i + 1]) ? [] : {};
      o = o[k];
    });
  };
  const arrays = {};
  root.querySelectorAll('[data-path]').forEach((i) => {
    const p = i.dataset.path;
    if (p.endsWith('[]')) { (arrays[p] ||= []); if (i.checked) arrays[p].push(i.value); return; }
    if (i.value === '') return;
    setPath(p, i.dataset.t === 'number' ? Number(i.value) : i.value);
  });
  for (const [p, v] of Object.entries(arrays)) setPath(p, v);
  const compact = (o) => (Array.isArray(o) ? o.filter((x) => x !== undefined).map(compact) : o && typeof o === 'object' ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, compact(v)])) : o);
  return compact(out);
}

// ---------- console ----------
export async function issuerConsole(el) {
  if (!types.length) types = (await get('/api/credential-types')).types;
  const { issuers } = await get('/api/issuer/issuers');
  if (!current || !issuers.find((i) => i.id === current)) current = issuers[0]?.id || null;
  const cur = issuers.find((i) => i.id === current);
  const issued = cur ? (await get(`/api/issuer/issuers/${cur.id}/credentials`)).credentials : [];
  mount(el, html`
    <div class="page-head"><div><h1>Issuer console <span class="pill warn">test kit</span></h1>
      <p class="muted">In a real deployment, DGFT, Customs, GSTN and banks issue credentials from their own systems. This console lets you play each of them to rehearse the full journey. The wallet never issues anything.</p></div>
      <button class="btn primary" data-act="newissuer">New issuer</button></div>
    <div class="row" style="margin-bottom:1rem">${issuers.map((i) => html`<button class="btn ${i.id === current ? 'primary' : ''}" data-act="pick" data-id="${i.id}">${i.name}</button>`)}</div>
    ${cur ? html`<div class="card"><div class="row"><div class="sp"><h2>${cur.name}</h2><p class="muted small">${cur.description}</p></div><button class="btn primary" data-act="issue">Issue a credential</button></div>
      <table class="kv"><tr><td>Issuer DID</td><td class="mono">${cur.did}</td></tr><tr><td>Issuance endpoint</td><td class="mono">${cur.base}</td></tr></table></div>
    <div class="card scroll"><h2>Credentials issued</h2>${issued.length ? html`<table><tr><th>Type</th><th>Held by</th><th>Key details</th><th>Status</th><th>Actions</th></tr>${issued.map((c) => html`<tr>
      <td><span class="pill brand">${typeLabel(c.type)}</span> <span class="tiny muted">${c.format}${c.copies > 1 ? ` ×${c.copies}` : ""}${c.notified ? ` · ${c.notified.replace("credential_", "")}` : ""}</span>${c.claims.version > 1 ? html` <span class="pill old">v${c.claims.version}</span>` : ''}</td>
      <td class="mono">${short(c.subject_did, 24)}</td>
      <td class="small">${c.claims.invoiceNumber || c.claims.shippingBillNumber || c.claims.noteNumber || c.claims.irmNumber || c.claims.delegateName || c.claims.legalName || ''}${c.claims.stage ? ` · ${title(c.claims.stage)}` : ''}</td>
      <td>${pill(c.status === 'active' ? 'valid' : c.status, title(c.status))}${c.reason ? html`<div class="tiny muted">${c.reason}</div>` : ''}</td>
      <td><div class="row">
        ${c.status === 'active' && types.find((t) => t.type === c.type)?.versioned ? html`<button class="btn small" data-act="newversion" data-id="${c.id}">New version</button>` : ''}
        ${c.status === 'active' && c.type === 'InvoiceCredential' ? html`<button class="btn small" data-act="note" data-id="${c.id}" data-kind="Credit">Credit note</button><button class="btn small" data-act="note" data-id="${c.id}" data-kind="Debit">Debit note</button>` : ''}
        ${c.status === 'active' ? html`<button class="btn small" data-act="suspend" data-id="${c.id}">Suspend</button>` : ''}
        ${c.status === 'suspended' ? html`<button class="btn small" data-act="reinstate" data-id="${c.id}">Reinstate</button>` : ''}
        ${['active', 'suspended'].includes(c.status) ? html`<button class="btn small danger" data-act="revoke" data-id="${c.id}">Revoke</button>` : ''}
        ${c.type === 'ShippingBillCredential' && ['let_export_order', 'egm_filed'].includes(c.claims?.stage) ? html`<button class="btn small" data-act="dte" data-jti="${c.jti}" title="UN Transparency Protocol">Publish UNTP shipment event</button>` : ''}</div></td></tr>`)}</table>`
      : html`<div class="empty">Nothing issued yet. Press “Issue a credential”.</div>`}</div>` : html`<div class="card empty">No issuers yet. Create one.</div>`}`);

  const sampleIec = () => undefined;
  async function issueDialog({ type, values, supersedesJti, lockType, heading }) {
    let typeRow = types.find((t) => t.type === type) || types[0];
    const m = modal(html`<h2>${heading || 'Issue a credential'}</h2>
      <p class="small muted">The credential will be signed by <b>${cur.name}</b>. You then get a link to give to the holder; they collect it into their wallet.</p>
      <form id="issueform"><label>Credential type<select id="tsel" ${lockType ? 'disabled' : ''}>${types.map((t) => html`<option value="${t.type}" ${t.type === typeRow.type ? 'selected' : ''}>${t.display_name}</option>`)}</select></label>
      <p class="small muted" id="tdesc">${typeRow.description}</p>
      <div class="row"><button class="btn small" type="button" id="fill">Fill with sample values</button></div>
      <div id="fields">${formFor(typeRow, values)}</div>
      ${supersedesJti ? html`<div class="banner info small">This replaces the earlier version. The issuer sets the version number; the old one will show as replaced.</div>` : ''}
      <label>Valid for (days) <span class="hint">leave blank for the type default</span><input type="number" id="days" min="1"></label>
      <fieldset><legend>Formats offered <span class="hint">(the wallet picks one)</span></legend>
        <label class="check lite"><input type="checkbox" name="fmt" value="vc+sd-jwt" checked>W3C VC as SD-JWT (selective disclosure)</label>
        <label class="check lite"><input type="checkbox" name="fmt" value="dc+sd-jwt">IETF SD-JWT VC, ES256 + X.509 (EU / HAIP)</label>
        <label class="check lite"><input type="checkbox" name="fmt" value="jwt_vc_json">W3C VC as JWT (VC-JOSE-COSE)</label>
        <label class="check lite"><input type="checkbox" name="fmt" value="ldp_vc">W3C VC JSON-LD with Data Integrity (Inji, UNTP, TradeTrust style)</label>
        <label class="check lite"><input type="checkbox" name="fmt" value="mso_mdoc">ISO mdoc (ISO 18013-5 / 23220, EU wallets)</label></fieldset>
      <div class="grid g2"><label class="check"><input type="checkbox" id="pin">Protect with a one-time PIN (tx_code)</label>
        <label>Deferred: ready after (seconds) <span class="hint">0 = immediately</span><input type="number" id="defer" min="0" max="3600" value="0"></label>
        <label>JSON-LD proof <span class="hint">(only for the JSON-LD format)</span><select id="suite"><option value="">eddsa-jcs-2022 (default)</option><option value="eddsa-rdfc-2022">eddsa-rdfc-2022 (RDF canonical)</option><option value="Ed25519Signature2020">Ed25519Signature2020 (MOSIP Inji, Sunbird RC)</option></select></label></div>
      <div class="row end" style="margin-top:1rem"><button class="btn" type="button" data-close-btn>Cancel</button><button class="btn primary" type="submit">Create offer</button></div></form>`);
    const $ = (s) => m.el.querySelector(s);
    const repaint = (vals) => { $('#fields').innerHTML = formFor(typeRow, vals).s; $('#tdesc').textContent = typeRow.description; };
    $('#tsel').onchange = (e) => { typeRow = types.find((t) => t.type === e.target.value); repaint(); };
    $('#fill').onclick = () => repaint(samples(sampleIec())[typeRow.type] || {});
    m.el.onclick = (e) => {
      const b = e.target.closest('[data-act=addrow]');
      if (!b) return;
      const fs = b.closest('fieldset');
      const rows = fs.querySelector('[data-rows]');
      const n = rows.querySelectorAll('[data-row]').length;
      const itemSchema = typeRow.subject_schema.properties[b.dataset.path].items;
      rows.insertAdjacentHTML('beforeend', rowHtml(itemSchema, b.dataset.path, n, {}).s);
    };
    $('#issueform').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const claims = collect($('#fields'));
        const days = $('#days').value;
        const formats = [...m.el.querySelectorAll('input[name=fmt]:checked')].map((x) => x.value);
        const r = await post(`/api/issuer/issuers/${cur.id}/offers`, { type: typeRow.type, claims, supersedesJti, validityDays: days ? Number(days) : undefined,
          formats: formats.length ? formats : undefined, txCode: $('#pin').checked || undefined, deferredSeconds: Number($('#defer').value) || undefined, ldpSuite: $('#suite').value || undefined });
        m.close();
        offerDialog(r);
      } catch (err) { toast(err.message, 'bad'); }
    };
  }
  async function offerDialog(r) {
    const q = await get(`/api/qr?text=${encodeURIComponent(r.walletLink)}`);
    const q2 = await get(`/api/qr?text=${encodeURIComponent(r.deepLink)}`);
    const mm = modal(html`<h2>Offer ready</h2><p class="small muted">Give this to the holder. It works once and expires in 24 hours. In real life it would arrive by email or QR code.</p>
      ${r.txCode ? html`<div class="banner warn"><b>PIN: <span class="mono">${r.txCode}</span></b><br><span class="small">Send the PIN separately (for example by SMS). The wallet asks for it.</span></div>` : ''}
      <p class="tiny muted">Formats: ${(r.formats || []).join(', ')} · grants: pre-authorised code and authorization code (PAR, PKCE, DPoP)</p>
      <label>Wallet link <span class="hint">(opens BTN Open Wallet and pre-fills the offer)</span></label><div class="codebox">${r.walletLink}</div>
      <label>Standard offer link <span class="hint">(for any OpenID4VCI 1.0 wallet app: EU wallets, Inji, Lissi, walt.id …)</span></label><div class="codebox">${r.deepLink}</div>
      <div class="row" style="gap:1.5rem;align-items:flex-start"><div><img class="qr" alt="QR code for BTN Open Wallet" src="${q.dataUrl}"><div class="tiny muted center">BTN Open Wallet</div></div>
        <div><img class="qr" alt="QR code for any OpenID4VCI wallet" src="${q2.dataUrl}"><div class="tiny muted center">Any OpenID4VCI wallet</div></div></div>
      ${r.links ? html`<details><summary class="small">More link styles</summary><table class="kv small">${[['haip', 'HAIP wallets (haip-vci://)'], ['eudi', 'EU reference wallet (eudi-openid4ci://)'], ['btnWebWallet', 'BTN web wallet (https link)']].map(([k, l]) => html`<tr><td>${l}</td><td><div class="codebox tiny">${r.links[k]}</div></td></tr>`)}<tr><td>Offer object (https)</td><td><div class="codebox tiny">${r.offerUri}</div></td></tr></table></details>` : ''}
      <div class="row end"><button class="btn" data-act="c1">Copy wallet link</button><button class="btn" data-act="c2">Copy standard link</button><button class="btn primary" data-close-btn>Done</button></div>`, { onClose: () => issuerConsole(el) });
    mm.el.querySelector('[data-act=c1]').onclick = () => copy(r.walletLink);
    mm.el.querySelector('[data-act=c2]').onclick = () => copy(r.deepLink);
  }

  bind(el, {
    pick: (t) => { current = t.dataset.id; issuerConsole(el); },
    issue: () => issueDialog({}),
    newversion: (t) => { const c = issued.find((x) => x.id === t.dataset.id); const { id, version, supersedes, ...rest } = c.claims; issueDialog({ type: c.type, values: rest, supersedesJti: c.jti, lockType: true, heading: `New version of ${typeLabel(c.type)}` }); },
    note: (t) => { const c = issued.find((x) => x.id === t.dataset.id); const k = t.dataset.kind; issueDialog({ type: `${k}NoteCredential`, lockType: true, heading: `${k} note against invoice ${c.claims.invoiceNumber}`,
      values: { noteNumber: `${k === 'Credit' ? 'CN' : 'DN'}-001`, noteDate: today(), sellerIec: c.claims.sellerIec, refersToInvoice: { invoiceNumber: c.claims.invoiceNumber, invoiceDate: c.claims.invoiceDate }, currency: c.claims.currency } }); },
    suspend: async (t) => { await post(`/api/issuer/issuers/${cur.id}/credentials/${t.dataset.id}/suspend`); toast('Suspended', 'ok'); issuerConsole(el); },
    reinstate: async (t) => { await post(`/api/issuer/issuers/${cur.id}/credentials/${t.dataset.id}/reinstate`); toast('Reinstated', 'ok'); issuerConsole(el); },
    dte: async (t) => { const r = await post(`/api/issuer/issuers/${cur.id}/untp/dte`, { shippingBillJti: t.dataset.jti }); toast('UNTP traceability event published', 'ok'); window.open(r.url, '_blank', 'noopener'); },
    revoke: async (t) => { const reason = prompt('Reason for revoking (the exporter will see this)?', 'Cancelled'); if (reason === null) return; await post(`/api/issuer/issuers/${cur.id}/credentials/${t.dataset.id}/revoke`, { reason }); toast('Revoked', 'ok'); issuerConsole(el); },
    newissuer: () => {
      const m = modal(html`<h2>New test issuer</h2><form id="nf"><label>Name<input name="name" required placeholder="e.g. State GST e-Invoice (test)"></label>
        <label>Short name <span class="hint">(lowercase, used in its DID)</span><input name="slug" required pattern="[a-z0-9][a-z0-9-]{1,40}"></label>
        <label>What it issues<input name="description"></label>
        <fieldset><legend>Add to the trust registry for</legend>${types.map((t) => html`<label class="check"><input type="checkbox" name="trust" value="${t.type}">${t.display_name}</label>`)}</fieldset>
        <div class="row end"><button class="btn" type="button" data-close-btn>Cancel</button><button class="btn primary" type="submit">Create</button></div></form>`);
      m.el.querySelector('#nf').onsubmit = async (e) => {
        e.preventDefault();
        const f = new FormData(e.target);
        try { const r = await post('/api/issuer/issuers', { name: f.get('name'), slug: f.get('slug'), description: f.get('description'), trustFor: f.getAll('trust') }); current = r.issuer.id; m.close(); issuerConsole(el); } catch (err) { toast(err.message, 'bad'); }
      };
    },
  });
}
