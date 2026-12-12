import { get, post, del } from '../api.js';
import { html, mount, bind, toast, copy, pill, checksList, fmtTime, title, short } from '../ui.js';
import { wallet, typeLabel } from '../state.js';

// Business network: what the wallet does machine to machine (ideas borrowed from the WE BUILD EU pilot).
const wp = () => `/api/wallets/${wallet().id}`;
const OFFER = { pending: 'Waiting for you', accepted: 'Accepted', accepted_auto: 'Accepted by your rule', declined: 'Declined', failed: 'Failed', expired: 'Expired' };
const offerPill = (s) => html`<span class="pill ${s.startsWith('accepted') ? 'valid' : s === 'pending' ? 'brand' : s === 'declined' ? '' : 'revoked'}">${OFFER[s] || title(s)}</span>`;

export async function business(el) {
  const info = await get(wp());
  const owner = info.role === 'owner';
  const [{ offers, endpoint }, rules, dir, { types }] = await Promise.all([get(`${wp()}/offers`), get(`${wp()}/rules`), get(`${wp()}/directory`), get('/api/credential-types')]);
  const typeOpts = types.map((t) => html`<option value="${t.type}">${t.display_name}</option>`);
  mount(el, html`
    <div class="page-head"><div><h1>Business network</h1><p class="muted">How other businesses find your wallet, send you credentials, and what your wallet may do on its own. Everything automatic follows a rule you set, is signed, and is logged.</p></div></div>

    <div class="card"><h2>Offers received</h2>
      <p class="small">Other businesses' systems can send credentials straight to your wallet's offer address. Nothing is stored until you accept it, unless a rule below says so.</p>
      ${offers.length ? html`<div class="scroll"><table><tr><th>From</th><th>Credential</th><th>Received</th><th>Status</th><th></th></tr>
        ${offers.map((o) => html`<tr><td><b>${o.issuer_name}</b><div class="tiny muted">${o.sender || o.credential_issuer}</div></td><td class="small">${(o.types || []).map(typeLabel).join(', ')}</td><td class="small">${fmtTime(o.received_at)}</td>
          <td>${offerPill(o.status)}${o.note ? html`<div class="tiny muted">${o.note}</div>` : ''}</td>
          <td>${o.status === 'pending' ? html`<div class="row"><button class="btn small primary" data-act="accept" data-id="${o.id}">Accept</button><button class="btn small" data-act="decline" data-id="${o.id}">Decline</button></div>` : o.credential_id ? html`<a class="btn small" href="#/credentials/${o.credential_id}">Open</a>` : ''}</td></tr>`)}</table></div>`
      : html`<div class="empty">No offers yet.</div>`}
      <details style="margin-top:.6rem"><summary class="small">Your offer address</summary>
        <div class="codebox">${endpoint.url}</div><div class="row" style="margin-top:.4rem"><button class="btn small" data-act="cp" data-v="${endpoint.url}">Copy</button></div>
        <p class="tiny muted">Listed in your DID document as CredentialOfferEndpoint. ${endpoint.secretSet ? 'Senders must present your offer secret.' : 'Anyone may send; nothing is stored without you or your rule.'}</p>
        ${owner ? html`<div class="row"><button class="btn small" data-act="secret">${endpoint.secretSet ? 'Make a new secret' : 'Require a secret'}</button>${endpoint.secretSet ? html`<button class="btn small" data-act="nosecret">Remove the secret</button>` : ''}
          <button class="btn small" data-act="toggle" data-on="${endpoint.acceptOffers ? '0' : '1'}">${endpoint.acceptOffers ? 'Stop accepting offers' : 'Accept offers again'}</button></div><div id="secret"></div>` : ''}</details></div>

    <div class="card"><h2>Automatic rules</h2>
      <p class="small">For routine exchanges with partners you trust. Setting a rule asks you to confirm it is you.</p>
      <div class="grid g2">
        <div><h3>Accept automatically</h3>
          ${rules.receive.length ? html`<ul class="small">${rules.receive.map((r) => html`<li>${typeLabel(r.type)} from <span class="mono">${short(r.issuer, 40)}</span> · used ${r.uses}× ${r.active ? '' : pill('expired', 'off')} ${owner && r.active ? html`<button class="btn tiny" data-act="rmrule" data-id="${r.id}">Remove</button>` : ''}</li>`)}</ul>` : html`<p class="tiny muted">None.</p>`}
          ${owner ? html`<form data-form="receive"><label>Issuer address or DID<input name="issuer" required placeholder="https://issuer.example/issuers/x or did:web:..."></label>
            <label>Credential<select name="type">${typeOpts}</select></label><button class="btn small" type="submit">Add rule</button></form>` : ''}</div>
        <div><h3>Share automatically</h3>
          ${rules.share.length ? html`<ul class="small">${rules.share.map((r) => html`<li><b>${r.businessName}</b>: ${r.credentials.map((c) => `${typeLabel(c.type)} (${c.claims.join(', ')})`).join('; ')} · used ${r.uses}/${r.maxUses ?? '∞'} ${r.active ? '' : pill('expired', r.status)} ${owner && r.active ? html`<button class="btn tiny" data-act="rmrule" data-id="${r.id}">Withdraw</button>` : ''}</li>`)}</ul>` : html`<p class="tiny muted">None.</p>`}
          ${owner ? html`<form data-form="share"><label>Business DID<input name="business" required placeholder="did:web:..."></label><label>Name<input name="businessName" placeholder="Partner Bank"></label>
            <label>Credential<select name="type">${typeOpts}</select></label><label>Details (comma separated)<input name="claims" required placeholder="iec, status"></label>
            <label>Up to how many requests<input type="number" name="maxUses" min="1" max="100" value="12"></label><button class="btn small" type="submit">Add rule</button></form>
            <p class="tiny muted">A share rule is a standing permission with a signed receipt. It appears under "Permissions given" and can be withdrawn there too.</p>` : ''}</div></div></div>

    <div class="card"><h2>BTN Directory</h2>
      <p class="small">Let partners find your wallet by your IEC, GSTIN, LEI or EUID. You can list an identifier only if your wallet holds a valid credential proving it. Lookups are exact-match only: nobody can browse the list.</p>
      ${dir.entries.length ? html`<table><tr><th>Identifier</th><th>Who can find it</th><th>Proof</th><th></th></tr>${dir.entries.map((e) => html`<tr><td class="mono">${e.scheme} ${e.identifier}</td>
        <td class="small">${e.visibility === 'public' ? 'Anyone' : `Only ${e.allow.length} partner(s) you allow`}</td><td class="small">${typeLabel(e.proofType)} ${e.stillProven ? pill('valid', 'proven') : pill('revoked', 'no longer proven')}</td>
        <td>${owner ? html`<button class="btn tiny" data-act="unlist" data-id="${e.id}">Remove</button>` : ''}</td></tr>`)}</table>` : html`<p class="tiny muted">Nothing listed.</p>`}
      ${owner && dir.provable.length ? html`<form data-form="publish" class="grid g2" style="margin-top:.6rem"><label>Identifier<select name="id">${dir.provable.map((p) => html`<option value="${p.scheme}|${p.identifier}">${p.scheme} ${p.identifier} (from ${typeLabel(p.proofType)})</option>`)}</select></label>
        <label>Who can find it<select name="visibility"><option value="partners">Only partners I allow</option><option value="public">Anyone</option></select></label>
        <label class="sp">Partner DIDs allowed (one per line)<textarea name="allow" rows="2"></textarea></label><div><button class="btn small primary" type="submit">List it</button></div></form>` : owner ? html`<p class="tiny muted">Receive your IEC DIA (or EBWOID) first; then you can list it.</p>` : ''}
      <form data-form="lookup" class="row" style="margin-top:.8rem"><select name="scheme">${Object.keys(dir.schemes).map((k) => html`<option>${k}</option>`)}</select><input name="identifier" required placeholder="Find a business: identifier"><button class="btn small" type="submit">Look up</button></form><div id="found"></div></div>`);

  bind(el, {
    accept: async (t) => { const r = await post(`${wp()}/offers/${t.dataset.id}/accept`); toast(r.pending ? 'The issuer is still preparing it' : 'Accepted', 'ok'); business(el); },
    decline: async (t) => { await post(`${wp()}/offers/${t.dataset.id}/decline`); toast('Declined'); business(el); },
    cp: async (t) => copy(t.dataset.v),
    secret: async () => { const r = await post(`${wp()}/endpoint`, { newSecret: true }); mount(el.querySelector('#secret'), html`<div class="banner warn">New secret (shown once): <span class="mono">${r.secret}</span> <button class="btn tiny" data-act="cp" data-v="${r.secret}">Copy</button></div>`); },
    nosecret: async () => { await post(`${wp()}/endpoint`, { clearSecret: true }); business(el); },
    toggle: async (t) => { await post(`${wp()}/endpoint`, { acceptOffers: t.dataset.on === '1' }); business(el); },
    rmrule: async (t) => { await del(`${wp()}/rules/${t.dataset.id}`); toast('Rule removed'); business(el); },
    receive: async (_f, d) => { await post(`${wp()}/rules/receive`, d); toast('Rule added', 'ok'); business(el); },
    share: async (_f, d) => { await post(`${wp()}/rules/share`, { business: d.business, businessName: d.businessName, maxUses: Number(d.maxUses), credentials: [{ type: d.type, claims: d.claims.split(',').map((x) => x.trim()).filter(Boolean) }] }); toast('Rule added', 'ok'); business(el); },
    publish: async (_f, d) => { const [scheme, identifier] = d.id.split('|'); await post(`${wp()}/directory`, { scheme, identifier, visibility: d.visibility, allow: String(d.allow || '').split(/\s+/).filter(Boolean) }); toast('Listed', 'ok'); business(el); },
    unlist: async (t) => { await del(`${wp()}/directory/${t.dataset.id}`); business(el); },
    lookup: async (_f, d) => {
      const r = await get(`${wp()}/directory/lookup?scheme=${encodeURIComponent(d.scheme)}&identifier=${encodeURIComponent(d.identifier)}`);
      mount(el.querySelector('#found'), html`<div class="banner ok"><b>${r.name}</b> · ${r.scheme} ${r.identifier} (proven by ${typeLabel(r.proof.credentialType)})<div class="tiny mono">${r.wallet.did}</div>
        <div class="row" style="margin-top:.4rem"><button class="btn tiny" data-act="cp" data-v="${r.wallet.did}">Copy DID</button><a class="btn tiny" href="#/documents?to=${encodeURIComponent(r.wallet.did)}">Send a document</a></div></div>`);
    },
  });
}

// ------------------------------------------------------------------ registered delivery
const DSTATUS = { sent: 'Sent', delivered: 'Delivered (receipt signed)', accepted: 'Accepted', rejected: 'Rejected', failed: 'Failed', received: 'New' };
const fileB64 = (file) => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result).split(',')[1]); r.onerror = rej; r.readAsDataURL(file); });
const download = (name, text) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' })); a.download = name; a.click(); URL.revokeObjectURL(a.href); };

export async function documents(el, ctx) {
  const info = await get(wp());
  const canSend = ['owner', 'signer'].includes(info.role);
  const [{ deliveries }, { credentials }] = await Promise.all([get(`${wp()}/deliveries`), get(`${wp()}/credentials`)]);
  const atts = credentials.filter((c) => c.status === 'valid' && c.type === 'EInvoiceAttestation');
  mount(el, html`
    <div class="page-head"><div><h1>Documents</h1><p class="muted">Send a business document (invoice PDF or XML, packing list) to another business's wallet with signed proof of every step: sent, received intact, accepted or rejected. An attestation (for example the eInvoice attestation) can travel with it and vouch for the exact file.</p></div></div>
    ${canSend ? html`<div class="card"><h2>Send a document</h2><form data-form="send" class="grid g2">
      <label>To: their identifier<div class="row"><select name="scheme"><option value="">(use DID)</option><option>IEC</option><option>GSTIN</option><option>LEI</option><option>EUID</option></select><input name="identifier" placeholder="IEC or GSTIN"></div></label>
      <label>…or their wallet DID<input name="to" value="${ctx?.query?.get?.('to') || ''}" placeholder="did:web:..."></label>
      <label>Subject<input name="subject" maxlength="200" placeholder="Invoice INV-2026-001"></label>
      <label>File (max 5 MB)<input type="file" name="file" required></label>
      <label class="sp">Attestation that vouches for this file (optional)<select name="attestation"><option value="">None</option>${atts.map((a) => html`<option value="${a.id}">${a.summary?.title || a.type}</option>`)}</select></label>
      <div><button class="btn primary" type="submit">Send with proof</button></div></form></div>` : ''}
    <div class="card scroll"><h2>Sent and received</h2>${deliveries.length ? html`<table><tr><th></th><th>Document</th><th>With</th><th>Status</th><th>Evidence</th><th></th></tr>
      ${deliveries.map((d) => html`<tr><td>${d.direction === 'in' ? '↓' : '↑'}</td><td><b>${d.filename}</b><div class="tiny muted">${d.subject} · ${Math.ceil(d.size / 1024)} KB</div>
        ${d.attestation ? html`<div class="tiny">${typeLabel(d.attestation.type)}: ${d.attestation.ok ? pill('valid', 'checks passed') : pill('revoked', d.attestation.quarantine ? 'quarantine' : 'did not pass')}</div>` : ''}</td>
        <td class="small">${d.peerName || short(d.peer, 30)}</td><td><span class="pill ${['accepted', 'delivered'].includes(d.status) ? 'valid' : ['rejected', 'failed'].includes(d.status) ? 'revoked' : 'brand'}">${DSTATUS[d.status] || d.status}</span></td>
        <td class="tiny">${d.evidence.map((e) => title(e.event)).join(' → ')}</td>
        <td><div class="row"><button class="btn tiny" data-act="open" data-id="${d.id}">Details</button>${d.direction === 'in' && d.status === 'received' && canSend ? html`<button class="btn tiny primary" data-act="ok" data-id="${d.id}">Accept</button><button class="btn tiny" data-act="no" data-id="${d.id}">Reject</button>` : ''}</div></td></tr>`)}</table>`
      : html`<div class="empty">No documents yet.</div>`}<div id="detail"></div></div>
    <details class="card"><summary>How the proof works</summary><p class="small">Each step creates evidence shaped like ETSI EN 319 522 (electronic registered delivery): the sender signs "submitted", the receiving wallet signs "received intact" with the file's SHA-256 fingerprint, and the recipient signs "accepted" or "rejected". Each is signed with the party's DID key plus a quantum-safe ML-DSA signature, and anyone can check it at <span class="mono">/erds/evidence/verify</span>. This is evidence between the two businesses, not a qualified (QERDS) service.</p></details>`);

  bind(el, {
    send: async (f, d) => {
      const file = f.querySelector('input[type=file]').files[0];
      if (!file) throw new Error('Choose a file');
      if (file.size > 5 * 1024 * 1024) throw new Error('The file is larger than 5 MB');
      const body = { subject: d.subject, filename: file.name.replace(/[^\w .,()-]/g, '_').slice(0, 120), mediaType: file.type || 'application/octet-stream', contentBase64: await fileB64(file), attestationCredentialId: d.attestation || undefined };
      if (d.scheme && d.identifier) Object.assign(body, { scheme: d.scheme, identifier: d.identifier }); else body.to = d.to;
      await post(`${wp()}/deliveries`, body);
      toast('Delivered. The receipt evidence is signed.', 'ok');
      documents(el, ctx);
    },
    ok: async (t) => { await post(`${wp()}/deliveries/${t.dataset.id}/accept`); toast('Accepted; the sender was sent signed evidence', 'ok'); documents(el, ctx); },
    no: async (t) => { const reason = prompt('Why are you rejecting it? (sent to the sender)') || ''; await post(`${wp()}/deliveries/${t.dataset.id}/reject`, { reason }); documents(el, ctx); }, // eslint-disable-line no-alert
    open: async (t) => {
      const { delivery: d } = await get(`${wp()}/deliveries/${t.dataset.id}`);
      mount(el.querySelector('#detail'), html`<div class="card" style="margin-top:1rem"><h3>${d.filename}</h3><table class="kv"><tr><td>Fingerprint</td><td class="mono tiny">${d.docHash}</td></tr><tr><td>With</td><td class="mono tiny">${d.peer}</td></tr></table>
        <div class="row"><a class="btn small" href="${wp()}/deliveries/${d.id}/document" download="${d.filename}">Download the file</a><button class="btn small" data-act="ev" data-id="${d.id}">Download the evidence</button></div>
        ${d.attestation ? html`<h4>${typeLabel(d.attestation.type)} from ${d.attestation.issuerName || d.attestation.issuer}</h4>${checksList([...(d.attestation.checks || []), ...(d.attestation.rules?.checks || []).map((c) => ({ ...c, label: `${c.id} ${c.label}` }))])}` : ''}</div>`);
    },
    ev: async (t) => { const { delivery: d } = await get(`${wp()}/deliveries/${t.dataset.id}`); download(`evidence-${d.id}.json`, JSON.stringify({ delivery: d.id, docHash: d.docHash, evidence: d.evidence }, null, 2)); },
  });
}
