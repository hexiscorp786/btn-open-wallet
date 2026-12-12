import { get, post, patch, del } from '../api.js';
import { html, mount, bind, toast, modal, pill, fmtTime, short, title, esc } from '../ui.js';
import { S } from '../state.js';

export async function trust(el) {
  const { entries, external } = await get('/api/trust');
  const { types } = await get('/api/credential-types');
  const admin = S.user.role === 'admin';
  const regs = admin ? (await get('/api/admin/registrar')).registrations : [];
  mount(el, html`<div class="page-head"><div><h1>Trust registry</h1><p class="muted">Which issuers the ecosystem accepts, for which credential types. A credential from an issuer that is not listed here is flagged “issuer not trusted”, and banks relying on the registry will refuse it.</p></div>
    ${admin && !external ? html`<button class="btn primary" data-act="add">Add an issuer</button>` : ''}</div>
    ${external ? html`<div class="banner info">This deployment uses an external trust registry: <span class="mono">${external}</span>. The list below is only the local fallback and is not consulted.</div>` : ''}
    <div class="card scroll">${entries.length ? html`<table><tr><th>Issuer</th><th>Credential type</th><th>Status</th><th>Issuer DID</th>${admin ? html`<th></th>` : ''}</tr>${entries.map((e) => html`<tr>
      <td><b>${e.issuer_name}</b>${e.note ? html`<div class="tiny muted">${e.note}</div>` : ''}</td><td>${types.find((t) => t.type === e.credential_type)?.display_name || e.credential_type}</td><td>${pill(e.status)}</td><td class="mono">${short(e.issuer_did, 34)}</td>
      ${admin ? html`<td><div class="row">${e.status === 'active' ? html`<button class="btn small" data-act="st" data-id="${e.id}" data-s="suspended">Suspend</button>` : html`<button class="btn small" data-act="st" data-id="${e.id}" data-s="active">Reinstate</button>`}
        ${e.status !== 'revoked' ? html`<button class="btn small danger" data-act="st" data-id="${e.id}" data-s="revoked">Revoke</button>` : ''}<button class="btn small" data-act="rm" data-id="${e.id}">Remove</button></div></td>` : ''}</tr>`)}</table>` : html`<div class="empty">No issuers listed. Nothing will be trusted until you add some.</div>`}</div>
    <p class="tiny muted">Published for other systems as an ETSI TS 119 602 List of Trusted Entities (<a href="/trust/lote.json" target="_blank" rel="noopener">JSON</a>, <a href="/trust/lote.jws" target="_blank" rel="noopener">signed</a>) and through AuthZEN trust evaluation (<span class="mono">POST /trust/evaluation</span>).</p>
    ${admin ? html`<div class="card"><h2>Registered relying parties</h2><p class="small muted">A registration certificate (ETSI TS 119 475) says who a bank or app is and exactly which credentials and details it may ask for. Wallets warn when a request asks for more.</p>
      ${regs.length ? html`<table><tr><th>Relying party</th><th>May ask for</th><th>Status</th><th></th></tr>${regs.map((r) => html`<tr><td><b>${r.name}</b><div class="tiny mono">${short(r.client_id, 40)}</div></td>
        <td class="small">${(r.credentials || []).map((c) => `${c.type} (${(c.claims || []).join(', ')})`).join('; ')}</td><td>${pill(r.status === 'active' && new Date(r.expires_at) > new Date() ? 'valid' : 'revoked', r.status)}</td>
        <td>${r.status === 'active' ? html`<button class="btn small danger" data-act="unreg" data-id="${r.id}">Revoke</button>` : ''}</td></tr>`)}</table>` : html`<p class="tiny muted">None yet.</p>`}
      <form data-form="reg" class="grid g2" style="margin-top:.6rem"><label>Relying party DID (client_id)<input name="clientId" required placeholder="did:web:..."></label><label>Name<input name="name" required></label>
        <label>Purpose<input name="purpose" required placeholder="Supplier onboarding"></label><label>Credential<select name="type">${types.map((t) => html`<option value="${t.type}">${t.display_name}</option>`)}</select></label>
        <label class="sp">Details it may ask for (comma separated)<input name="claims" required placeholder="iec, status"></label><div><button class="btn small primary" type="submit">Register</button></div></form></div>` : ''}`);
  bind(el, {
    add: () => {
      const m = modal(html`<h2>Add an issuer to the registry</h2><form id="tf"><label>Issuer name<input name="issuerName" required placeholder="e.g. DGFT"></label>
        <label>Issuer DID <span class="hint">(did:web:… of the issuer; the issuer gives you this)</span><input name="issuerDid" required placeholder="did:web:dgft.gov.in"></label>
        <label>May issue<select name="credentialType">${types.map((t) => html`<option value="${t.type}">${t.display_name}</option>`)}</select></label>
        <label>Note <span class="hint">(optional)</span><input name="note"></label><div class="row end"><button class="btn" type="button" data-close-btn>Cancel</button><button class="btn primary" type="submit">Add</button></div></form>`);
      m.el.querySelector('#tf').onsubmit = async (e) => { e.preventDefault(); try { await post('/api/admin/trust', Object.fromEntries(new FormData(e.target))); m.close(); toast('Added', 'ok'); trust(el); } catch (err) { toast(err.message, 'bad'); } };
    },
    st: async (t) => { await patch(`/api/admin/trust/${t.dataset.id}`, { status: t.dataset.s }); toast('Updated. Wallets re-check within minutes.', 'ok'); trust(el); },
    rm: async (t) => { if (!confirm('Remove this entry?')) return; await del(`/api/admin/trust/${t.dataset.id}`); trust(el); },
    reg: async (_f, d) => { await post('/api/admin/registrar', { clientId: d.clientId, name: d.name, purpose: d.purpose, credentials: [{ type: d.type, claims: d.claims.split(',').map((x) => x.trim()).filter(Boolean) }] }); toast('Registered', 'ok'); trust(el); },
    unreg: async (t) => { await post(`/api/admin/registrar/${t.dataset.id}/revoke`); trust(el); },
  });
}

export async function types(el) {
  const { types: list } = await get('/api/credential-types');
  const admin = S.user.role === 'admin';
  mount(el, html`<div class="page-head"><div><h1>Credential types</h1><p class="muted">Each kind of credential the wallet can store, with its schema. New types are registered here, not by changing the wallet.</p></div>
    ${admin ? html`<button class="btn primary" data-act="add">Register a new type</button>` : ''}</div>
    <p class="small">${list.filter((t) => t.ecosystem === 'webuild').length} types come from the WE BUILD EU business-wallet pilot and keep its own type identifier (vct), so EU business wallets recognise them. <a href="/catalogue" target="_blank" rel="noopener">Machine-readable catalogue</a></p>
    <div class="grid g2">${list.map((t) => html`<div class="card"><div class="row"><h2 class="sp">${t.display_name}</h2>${t.ecosystem === 'webuild' ? html`<span class="pill brand">WE BUILD</span>` : ''}${t.self_issuable ? html`<span class="pill">can be self-issued</span>` : ''}${t.versioned ? html`<span class="pill brand">versioned</span>` : ''}<span class="pill">${t.holder_kind === 'signer' ? 'held by a signer' : 'held by the entity'}</span></div>
      <p class="small muted">${t.description}</p><p class="tiny"><b>Technical name:</b> <span class="mono">${t.type}</span>${t.vct ? html` · <b>vct:</b> <span class="mono">${t.vct}</span>` : ''}${t.legal_category ? html` · ${t.legal_category}` : ''}${t.rulebook_url ? html` · <a href="${t.rulebook_url}" target="_blank" rel="noopener">rulebook</a>` : ''}</p>
      <details><summary>Schema and sharing rules</summary><p class="tiny"><b>Can be hidden when sharing:</b> ${(t.sd_claims || []).join(', ') || 'none'}</p><p class="tiny"><b>Linked by:</b> ${Object.entries(t.refs || {}).map(([k, v]) => `${k} ← ${v}`).join('; ') || 'nothing'}</p><div class="codebox">${JSON.stringify(t.subject_schema, null, 2)}</div></details></div>`)}</div>`);
  bind(el, {
    add: () => {
      const example = { type: 'BillOfLadingCredential', display_name: 'Bill of Lading', description: 'Carrier document for a shipment', holder_kind: 'entity', versioned: false, default_validity_days: 365,
        subject_schema: { type: 'object', required: ['blNumber', 'iec'], properties: { blNumber: { type: 'string' }, iec: { type: 'string', pattern: '^[A-Z0-9]{10}$' }, vessel: { type: 'string' }, invoiceRefs: { type: 'array', items: { type: 'object', required: ['invoiceNumber'], properties: { invoiceNumber: { type: 'string' } } } } } },
        sd_claims: ['vessel'], refs: { iec: 'iec', invoiceNumber: 'invoiceRefs[].invoiceNumber' } };
      const m = modal(html`<h2>Register a credential type</h2><p class="small muted">Describe the new credential as JSON. “subject_schema” is a JSON Schema for its details. “sd_claims” lists details a holder may hide. “refs” says which details link it to other credentials (iec, invoiceNumber, shippingBillNumber).</p>
        <form id="rf"><textarea id="def" style="min-height:320px">${JSON.stringify(example, null, 2)}</textarea><div class="row end" style="margin-top:.7rem"><button class="btn" type="button" data-close-btn>Cancel</button><button class="btn primary" type="submit">Register</button></div></form>`);
      m.el.querySelector('#rf').onsubmit = async (e) => { e.preventDefault(); try { await post('/api/admin/credential-types', JSON.parse(m.el.querySelector('#def').value)); m.close(); toast('Type registered', 'ok'); types(el); } catch (err) { toast(err.message, 'bad'); } };
    },
  });
}

export async function system(el) {
  const [o, a, v] = await Promise.all([get('/api/admin/overview'), get('/api/admin/audit'), get('/api/admin/audit/verify')]);
  mount(el, html`<div class="page-head"><div><h1>System and audit</h1><p class="muted">Health of this deployment.</p></div><button class="btn" data-act="refresh">Re-check every credential now</button></div>
    ${!S.config.publicUrl.startsWith('https') ? html`<div class="banner warn"><b>This deployment is not on https.</b> Fine for a local trial; do not use real data. Identities (DIDs) are tied to this address.</div>` : ''}
    <div class="grid g4"><div class="card stat"><b>${o.users}</b><span>Users</span></div><div class="card stat"><b>${o.wallets}</b><span>Wallets</span></div><div class="card stat"><b>${o.credentials}</b><span>Credentials stored</span></div><div class="card stat"><b>${o.consents}</b><span>Permissions given</span></div></div>
    <div class="card"><h2>Deployment</h2><table class="kv"><tr><td>Public address</td><td class="mono">${o.publicUrl}</td></tr><tr><td>Identity base (DID)</td><td class="mono">${o.didBase}</td></tr><tr><td>Database</td><td>${o.database === 'postgres' ? 'PostgreSQL (production)' : 'Embedded PGlite (trial only; use PostgreSQL for production)'}</td></tr>
      <tr><td>Issuer test kit</td><td>${S.config.issuerKit ? pill('warn', 'on (switch off for production)') : pill('valid', 'off')}</td></tr><tr><td>Bank test kit</td><td>${S.config.verifierKit ? pill('warn', 'on (switch off for production)') : pill('valid', 'off')}</td></tr>
      <tr><td>Self sign-up</td><td>${S.config.signup ? 'Open' : 'Closed'}</td></tr></table></div>
    <div class="card"><div class="row"><h2 class="sp">Audit log integrity</h2>${v.ok ? pill('valid', `Intact · ${v.rows} entries`) : pill('invalid', `BROKEN at entry ${v.brokenAtRow}`)}</div>
      <p class="small muted">Every entry stores a fingerprint of the one before it, so any edit or deletion is detectable.</p>
      <div class="scroll"><table><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th></tr>${a.events.slice(0, 60).map((e) => html`<tr><td class="small">${fmtTime(e.ts)}</td><td class="small">${short(e.actor, 30)}</td><td>${e.action}</td><td class="mono">${short(e.target || '', 30)}</td></tr>`)}</table></div></div>`);
  bind(el, { refresh: async () => { const r = await post('/api/admin/status-refresh'); toast(`${r.checked} credentials checked`, 'ok'); system(el); } });
}
