import { get, post } from '../api.js';
import { html, mount, bind, toast, copy, modal, pill, checksList, fmtDate, fmtTime, title, short } from '../ui.js';
import { wallet, typeLabel } from '../state.js';
import { qrImg } from './exchange.js';

const wp = () => `/api/wallets/${wallet().id}`;
const val = (v) => (v && typeof v === 'object' ? JSON.stringify(v) : String(v));
const isoDay = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);

// ================================================================== Create a proof (holder-made VP)
export async function proofs(el) {
  const [{ credentials }, { proofs: list }, opts, info] = await Promise.all([get(`${wp()}/credentials`), get(`${wp()}/proofs`), get('/api/consent-options'), get(wp())]);
  const usable = credentials.filter((c) => c.status === 'valid' && c.current !== false);
  const canMake = ['owner', 'signer'].includes(info.role);
  // details per credential, to tick
  const details = await Promise.all(usable.map((c) => get(`${wp()}/credentials/${c.id}`).then((r) => r.credential)));
  mount(el, html`
    <div class="page-head"><div><h1>Create a proof</h1><p class="muted">Make a proof yourself, without waiting to be asked. Pick credentials, tick only the details to show, say who it is for and for how long. You get a link and QR code. Whoever opens it can check it is genuine.</p></div></div>
    ${canMake ? html`<form data-form="make" class="card"><h2>1. What to show</h2>
      ${details.length ? html`<div class="grid g2">${details.map((c) => {
        const sd = new Set(c.typeInfo.sdClaims);
        const claims = Object.entries(c.claims).filter(([k]) => k !== 'id');
        return html`<div class="card flat" style="margin:0"><label class="check"><input type="checkbox" data-cred="${c.id}"><span><b>${typeLabel(c.type)}</b>: ${c.summary.title}<br><span class="tiny muted">${c.summary.subtitle}</span></span></label>
          <div class="small" style="margin:.4rem 0 0 1.4rem">${claims.map(([k, v]) => sd.has(k)
            ? html`<label class="check lite"><input type="checkbox" data-of="${c.id}" data-claim="${k}">${title(k)} <span class="tiny muted">${short(val(v), 30)}</span></label>`
            : html`<div class="tiny muted">✓ ${title(k)} (always shown with this credential)</div>`)}</div></div>`; })}</div>`
        : html`<div class="banner warn">You have no valid credentials to show yet.</div>`}
      <h2 style="margin-top:1rem">2. Who it is for, and why</h2>
      <div class="grid g2"><label>Purpose <span class="hint">(they see this)</span><input name="purpose" required maxlength="300" placeholder="e.g. Supplier onboarding with Acme Imports"></label>
        <label>Purpose type<select name="purposeCode">${Object.entries(opts.purposeCodes).map(([k, v]) => html`<option value="${k}">${v}</option>`)}</select></label>
        <label>Recipient's DID <span class="hint">(optional: only they can use it. Empty = anyone with the link)</span><input name="audienceDid" placeholder="did:web:bank.example"></label>
        <label>Recipient's name <span class="hint">(optional)</span><input name="audienceName" placeholder="e.g. Acme Imports LLC"></label></div>
      <h2 style="margin-top:1rem">3. Your consent</h2>
      <div class="grid g2"><label class="card flat check" style="margin:0"><input type="radio" name="consentType" value="one_time" checked><span><b>${opts.consentTypes.one_time.label}</b><br><span class="tiny muted">Use once; delete after the link expires.</span></span></label>
        <label class="card flat check" style="margin:0"><input type="radio" name="consentType" value="time_bound"><span><b>${opts.consentTypes.time_bound.label}</b><br><span class="tiny muted">They may rely on it until the date you set.</span></span></label></div>
      <div class="grid g3" style="margin-top:.6rem"><label>Link works until<input type="date" name="until" value="${isoDay(3)}" min="${isoDay(1)}" max="${isoDay(365)}"></label>
        <label>Max times it can be opened <span class="hint">(optional)</span><input type="number" name="maxViews" min="1" max="1000" placeholder="no limit"></label><div></div></div>
      <label class="check"><input type="checkbox" name="thirdParty"><span>Recipient may pass it on to others for this purpose</span></label>
      <label class="check"><input type="checkbox" name="crossBorder"><span>May be stored or processed outside India</span></label>
      <div class="row" style="margin-top:1rem"><button class="btn primary" type="submit">Create proof and sign consent</button></div>
      <div id="made"></div></form>` : html`<div class="banner info">Only owners and signers can create proofs.</div>`}
    <div class="card scroll"><h2>Your proofs</h2>${list.length ? html`<table><tr><th>For</th><th>Purpose</th><th>Shows</th><th>Opened</th><th>Until</th><th>Status</th><th></th></tr>
      ${list.map((p) => html`<tr><td>${p.audience_name}</td><td class="small">${p.purpose}</td><td class="small">${(p.summary.credentials || []).map((c) => html`<div><b>${typeLabel(c.type)}</b>: ${c.shared.map(title).join(', ')}</div>`)}</td>
        <td>${p.views}${p.max_views ? ` / ${p.max_views}` : ''}</td><td class="small">${fmtDate(p.expires_at)}</td><td>${pill(p.status === 'active' ? 'valid' : p.status, p.status)}</td>
        <td>${p.status === 'active' ? html`<button class="btn small danger" data-act="revoke" data-id="${p.id}">Withdraw</button>` : ''}</td></tr>`)}</table>` : html`<div class="empty">No proofs yet.</div>`}</div>`);

  bind(el, {
    make: async (f, d) => {
      const items = [...f.querySelectorAll('[data-cred]:checked')].map((cb) => ({ credentialId: cb.dataset.cred, reveal: [...f.querySelectorAll(`[data-of="${cb.dataset.cred}"]:checked`)].map((x) => x.dataset.claim) }));
      if (!items.length) throw new Error('Tick at least one credential');
      const r = await post(`${wp()}/proofs`, { items, purpose: d.purpose, purposeCode: d.purposeCode, audienceDid: d.audienceDid.trim() || undefined, audienceName: d.audienceName.trim() || undefined,
        consentType: d.consentType, validUntil: new Date(`${d.until}T23:59:59`).toISOString(), maxViews: d.maxViews || undefined, thirdParty: !!d.thirdParty, crossBorder: !!d.crossBorder });
      const qr = await qrImg(r.link);
      mount(el.querySelector('#made'), html`<div class="banner ok" style="margin-top:1rem"><b>Proof ready.</b> Valid until ${fmtTime(r.expiresAt)}${r.audience.startsWith('did:') ? `, only for ${r.audience}` : ', for anyone with the link'}.
        <div class="row" style="margin-top:.6rem;align-items:flex-start;gap:1rem">${qr}<div class="sp"><div class="codebox">${r.link}</div>
        <div class="row" style="margin-top:.4rem"><button class="btn small" data-act="cp" data-v="${r.link}">Copy link</button><button class="btn small" data-act="cp" data-v="${r.apiUrl}">Copy machine link</button><a class="btn small" href="${r.link}" target="_blank" rel="noopener">Open check page</a></div>
        <p class="tiny muted">The link contains a secret. Anyone who has it can see the details you ticked, until it expires or you withdraw it.</p></div></div></div>`);
      toast('Proof created', 'ok');
    },
    cp: async (t) => copy(t.dataset.v),
    revoke: async (t) => { if (!confirm('Withdraw this proof? The link stops working at once.')) return; await post(`${wp()}/proofs/${t.dataset.id}/revoke`); toast('Withdrawn', 'ok'); proofs(el); },
  });
}

// ================================================================== Public: check a proof
const pubGet = async (u) => { const r = await fetch(u); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j?.error?.message || `Error ${r.status}`); return j; };
const pubPost = async (u, b) => { const r = await fetch(u, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j?.error?.message || `Error ${r.status}`); return j; };

const FMT = { 'vc+sd-jwt': 'W3C VC as SD-JWT', 'dc+sd-jwt': 'IETF SD-JWT VC', jwt_vc_json: 'W3C VC as JWT', ldp_vc: 'W3C VC JSON-LD (Data Integrity)', mso_mdoc: 'ISO mdoc' };
function vcVerdict(r) {
  return html`<div class="banner ${r.verified ? 'ok' : r.status === 'untrusted' ? 'warn' : 'bad'}"><b>${r.verified ? 'Genuine and current. Every check passed.' : `Not accepted: ${r.status || 'invalid'}.`}</b><br>
    <span class="small">${FMT[r.format] || r.format || 'Unknown format'}${r.type ? ` · ${typeLabel(r.type)}` : ''}${r.issuer ? ` · issued by ${r.issuer}` : ''}</span></div>
    ${r.credentialSubject ? html`<div class="card"><h2>What it says</h2><table class="kv">${Object.entries(r.credentialSubject).filter(([k]) => k !== 'id').map(([k, x]) => html`<tr><td>${title(k)}</td><td>${val(x)}</td></tr>`)}</table>
      <p class="tiny muted">Selective-disclosure credentials show only the details included in what you pasted.</p></div>` : ''}
    <div class="card"><h2>Checks</h2>${checksList(r.results)}</div>`;
}

function verdict(r) {
  return html`<div class="banner ${r.ok ? 'ok' : 'bad'}"><b>${r.ok ? 'Genuine. Every check passed.' : 'Not accepted. One or more checks failed.'}</b><br>
    <span class="small">Checked: issuer signature, nothing changed, issuer is trusted, not expired, revoked or suspended, made by the holder's own key for this proof.</span></div>
    ${r.consent ? html`<div class="card"><h2>Terms set by the holder</h2><table class="kv small"><tr><td>Consent</td><td>${{ one_time: 'Just this once', time_bound: 'For a set period' }[r.consent.type] || r.consent.type}${r.consent.validUntil ? ` until ${fmtDate(r.consent.validUntil)}` : ''}</td></tr>
      <tr><td>Keep the data for</td><td>${r.consent.retentionDays ?? '—'} days</td></tr><tr><td>Pass on to others</td><td>${r.consent.thirdPartySharing ? 'Allowed' : 'Not allowed'}</td></tr><tr><td>Signed by</td><td class="mono tiny">${r.consent.grantedBy || '—'}</td></tr></table></div>` : ''}
    ${r.credentials.map((c) => html`<div class="card"><div class="row"><h2 class="sp">${typeLabel(c.type)}</h2>${pill(c.ok ? 'valid' : 'invalid', c.ok ? 'checks passed' : 'checks failed')}</div>
      <table class="kv">${Object.entries(c.shared).filter(([k]) => k !== 'id').map(([k, v]) => html`<tr><td>${title(k)}</td><td>${val(v)}</td></tr>`)}</table>
      <p class="tiny muted">Issued by ${c.issuerName || ''} <span class="mono">${c.issuer}</span>${c.validUntil ? ` · valid until ${fmtDate(c.validUntil)}` : ''}</p>
      <details ${c.ok ? '' : 'open'}><summary>What was checked</summary>${checksList(c.checks)}</details></div>`)}`;
}
const frame = (inner) => html`<div class="auth" style="place-items:start center"><div class="box" style="max-width:820px;margin-top:2rem">
  <div class="brand">BTN Open Wallet · Check a proof</div>${inner}<p class="tiny muted" style="margin-top:1rem">This page checks a proof against public keys and status lists. It does not need an account. <a href="#/check">Check another proof</a></p></div></div>`;

export async function proofPublic(app, ctx) {
  const id = ctx.params[0]; const k = ctx.query.get('k');
  mount(app, frame(html`<p class="muted">Checking…</p>`));
  try {
    const r = await pubGet(`/proofs/${encodeURIComponent(id)}/verify?k=${encodeURIComponent(k || '')}`);
    mount(app, frame(html`<h1>${r.holderName}</h1><p class="muted">shared this proof for: <b>${r.purpose}</b><br><span class="tiny mono">${r.holder}</span></p>${verdict(r)}`));
  } catch (e) { mount(app, frame(html`<div class="banner bad"><b>This proof cannot be shown.</b><br>${e.message}</div>`)); }
}
export async function checkPublic(app) {
  mount(app, frame(html`<h1>Check a proof or a credential</h1><p class="muted">Paste a BTN proof link, a proof package (JSON), or any credential from any wallet: W3C JSON-LD, JWT, SD-JWT, SD-JWT VC or ISO mdoc. Nothing you paste is stored.</p>
    <form id="ck"><textarea name="v" style="min-height:120px" placeholder="https://…/#/proof/…?k=…   or   { &quot;vp_token&quot;: … }   or   eyJ…   or   { &quot;@context&quot;: … }"></textarea>
    <label>…or choose a credential file<input type="file" name="f" accept=".sd-jwt,.jwt,.json,.jsonld,.mdoc,.txt,.vc"></label>
    <button class="btn primary" type="submit" style="margin-top:.6rem">Check</button></form><div id="out"></div>`));
  app.querySelector('#ck').onsubmit = async (e) => {
    e.preventDefault();
    const file = e.target.f.files[0];
    const v = (file ? await file.text() : e.target.v.value).trim(); const out = app.querySelector('#out');
    try {
      if (!v) throw new Error('Paste something to check');
      const obj = v.startsWith('{') ? JSON.parse(v) : null;
      if (obj && (obj.vp_token || obj.vpToken)) mount(out, verdict(await pubPost('/verify/presentation', obj)));
      else if (obj || /^eyJ/.test(v) || /^[A-Za-z0-9_-]{60,}$/.test(v)) mount(out, vcVerdict(await pubPost('/vc-api/credentials/verify', { verifiableCredential: obj || v })));
      else { const m = v.match(/#\/proof\/([^?]+)\?k=([^&\s]+)/); if (!m) throw new Error('Not a proof link'); location.hash = `#/proof/${m[1]}?k=${m[2]}`; }
    } catch (err) { mount(out, html`<div class="banner bad">${err.message}</div>`); }
  };
}

// ================================================================== BTN events (this wallet)
const CAT_PILL = { credential: 'brand', consent: 'valid', presentation: 'pending', exchange: '', financing: 'warn', authority: 'brand', issuance: '', document: '' };
export async function events(el, ctx) {
  const [{ events: list, chain, registryUrl, eventsOn }, cat, info] = await Promise.all([get(`${wp()}/btn-events`), get('/api/btn-event-types'), get(wp())]);
  const f = ctx.query.get('cat') || '';
  const rows = f ? list.filter((e) => e.category === f) : list;
  const pending = list.filter((e) => e.delivery !== 'delivered').length;
  const desc = Object.fromEntries(cat.types.map((t) => [t.type, t.description]));
  mount(el, html`<div class="page-head"><div><h1>BTN events</h1><p class="muted">Everything that happens to your credentials and consents becomes a signed event, sent to the BTN Event Registry. Events carry only references and fingerprints, never your details. The registry signs a receipt for each one.</p></div>
      ${info.role === 'owner' ? html`<button class="btn" data-act="sync">Send pending now</button>` : ''}</div>
    <div class="grid g4" style="margin-bottom:1rem">
      <div class="card stat" style="margin:0"><b>${list.length}</b><span>events signed by this wallet</span></div>
      <div class="card stat" style="margin:0"><b>${list.length - pending}</b><span>in the BTN registry (receipt held)</span></div>
      <div class="card stat" style="margin:0"><b>${pending}</b><span>${eventsOn ? 'waiting to be sent (retried automatically)' : 'not sent: events are switched off'}</span></div>
      <div class="card stat" style="margin:0"><b>${chain.ok ? '✓' : '✕'}</b><span>${chain.ok ? 'chain intact' : `chain broken at ${chain.brokenAt}`}</span></div></div>
    <div class="row" style="margin-bottom:.8rem"><a class="btn small ${!f ? 'primary' : ''}" href="#/events">All</a>${Object.entries(cat.categories).filter(([k]) => list.some((e) => e.category === k)).map(([k, v]) => html`<a class="btn small ${f === k ? 'primary' : ''}" href="#/events?cat=${k}" title="${v}">${title(k)}</a>`)}<span class="sp"></span><span class="tiny muted">Registry: <span class="mono">${registryUrl}</span></span></div>
    <div class="card scroll">${rows.length ? html`<table><tr><th>When</th><th>Event</th><th>About</th><th>Registry</th><th></th></tr>${rows.map((e) => html`<tr><td class="small">${fmtTime(e.occurredAt)}</td>
      <td><b>${title(e.type.toLowerCase())}</b> <span class="pill ${CAT_PILL[e.category] || ''}">${e.category}</span><div class="tiny muted">${desc[e.type] || ''}</div></td>
      <td class="tiny mono">${e.credential ? short(e.credential, 22) : e.consent ? `consent ${short(e.consent, 10)}` : '—'}</td>
      <td>${e.delivery === 'delivered' ? html`<span class="pill valid">#${e.receipt?.seq}</span>` : html`<span class="pill ${e.delivery === 'failed' ? 'revoked' : 'pending'}" title="${e.lastError || ''}">${e.delivery}</span>`}</td>
      <td><button class="btn small" data-act="open" data-id="${e.id}">View</button></td></tr>`)}</table>` : html`<div class="empty">No events yet.</div>`}</div>`);
  bind(el, {
    sync: async () => { const r = await post(`${wp()}/btn-events/sync`); toast(`${r.delivered} sent`, 'ok'); events(el, ctx); },
    open: async (t) => {
      const e = list.find((x) => x.id === t.dataset.id);
      const payload = JSON.parse(atob(e.jws.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      const m = modal(html`<h2>${title(e.type.toLowerCase())}</h2><p class="small muted">${desc[e.type] || ''}</p>
        <table class="kv small"><tr><td>Signed by</td><td class="mono tiny">${e.actor}</td></tr><tr><td>When</td><td>${fmtTime(e.occurredAt)}</td></tr>
        ${e.document ? html`<tr><td>Document key</td><td class="mono tiny">${e.document}</td></tr>` : ''}${e.credential ? html`<tr><td>Credential</td><td class="mono tiny">${e.credential}</td></tr>` : ''}${e.consent ? html`<tr><td>Consent</td><td class="mono tiny">${e.consent}</td></tr>` : ''}
        <tr><td>Chain</td><td class="mono tiny">${short(e.prevHash, 12)} → ${short(e.hash, 12)}</td></tr>
        <tr><td>Registry receipt</td><td>${e.receipt ? html`#${e.receipt.seq}, ${e.receipt.source_tag || ''}, ${fmtTime(e.receipt.received_at)}` : e.lastError || e.delivery}</td></tr></table>
        <details open><summary>Signed event (decoded)</summary><div class="codebox">${JSON.stringify(payload, null, 2)}</div></details>
        <div class="row end" style="margin-top:.8rem"><button class="btn" data-act="cpj">Copy signed event</button><button class="btn primary" data-close-btn>Close</button></div>`);
      m.el.querySelector('[data-act=cpj]').onclick = () => copy(e.jws);
    },
  });
}

// ================================================================== BTN registry (reference registry view)
async function sha256b64u(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return btoa(String.fromCharCode(...new Uint8Array(d))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const invoiceKey = async (iec, no) => `invoice:${await sha256b64u(`btn:doc:v1|invoice|${String(iec).trim().toUpperCase()}|${String(no).trim().toUpperCase()}`)}`;

export async function registry(el) {
  let stats; let recent;
  try { [stats, recent] = await Promise.all([pubGet('/btn-registry/stats'), pubGet('/btn-registry/events?limit=60')]); }
  catch (e) { mount(el, html`<div class="banner warn"><b>The built-in BTN registry is not running on this server.</b> Events go to the registry set in BTN_REGISTRY_URL. ${e.message}</div>`); return; }
  const n = (arr, k, v) => arr.find((x) => x[k] === v)?.n || 0;
  mount(el, html`<div class="page-head"><div><h1>BTN registry <span class="pill warn">reference</span></h1><p class="muted">A working stand-in for the shared BTN registry: Event Registry (signed events, one hash chain), Consent Registry (is a consent still active?) and document state (is an invoice already being financed?). It stores references and fingerprints only.</p></div></div>
    <div class="grid g4" style="margin-bottom:1rem">
      <div class="card stat" style="margin:0"><b>${stats.chain.events}</b><span>events · chain ${stats.chain.ok ? 'intact' : 'BROKEN'}</span></div>
      <div class="card stat" style="margin:0"><b>${n(stats.consents, 'status', 'active')}</b><span>active consents (${stats.consents.reduce((s, x) => s + x.n, 0)} registered)</span></div>
      <div class="card stat" style="margin:0"><b>${n(stats.documents, 'financing_state', 'locked') + n(stats.documents, 'financing_state', 'financed')}</b><span>invoices locked or financed</span></div>
      <div class="card stat" style="margin:0"><b>${stats.byCategory.length}</b><span>event categories in use</span></div></div>
    <div class="grid g2">
      <div class="card"><h2>Is this invoice already financed?</h2><p class="small muted">The registry only knows a fingerprint of IEC + invoice number. Type them here; the fingerprint is computed in your browser.</p>
        <form id="doc"><div class="grid g2"><label>Seller IEC<input name="iec" required></label><label>Invoice number<input name="no" required></label></div><button class="btn primary" type="submit" style="margin-top:.6rem">Look up</button></form><div id="docout"></div></div>
      <div class="card"><h2>Is this consent still active?</h2><form id="cs"><label>Consent id<input name="id" required></label><button class="btn primary" type="submit" style="margin-top:.6rem">Check</button></form><div id="csout"></div></div></div>
    <div class="card scroll"><h2>Latest events</h2><table><tr><th>#</th><th>Event</th><th>Source</th><th>Actor</th><th>When</th></tr>${recent.events.map((e) => html`<tr><td>${e.seq}</td><td><b>${title(e.type.toLowerCase())}</b> <span class="tiny muted">${e.category}</span>${e.outcome?.lock ? html` <span class="pill ${e.outcome.lock.granted ? 'valid' : 'revoked'}">lock ${e.outcome.lock.granted ? 'granted' : 'refused'}</span>` : ''}</td>
      <td><span class="pill ${e.sourceTag === 'Authoritative' ? 'valid' : e.sourceTag === 'Verified' ? 'brand' : ''}">${e.sourceTag}</span></td><td class="tiny mono">${short(e.actor, 40)}</td><td class="small">${fmtTime(e.receivedAt)}</td></tr>`)}</table></div>`);
  el.querySelector('#doc').onsubmit = async (e) => {
    e.preventDefault();
    const box = el.querySelector('#docout');
    try {
      const key = await invoiceKey(e.target.iec.value, e.target.no.value);
      const d = await pubGet(`/btn-registry/documents/${encodeURIComponent(key)}`);
      const st = { none: 'Not financed', locked: 'Locked: a financier is assessing it', financed: 'Financed', closed: 'Financing closed' }[d.financing.state] || d.financing.state;
      mount(box, d.known ? html`<div class="banner ${d.financing.state === 'none' || d.financing.state === 'closed' ? 'ok' : 'warn'}" style="margin-top:.8rem"><b>${st}</b>${d.financing.heldBy ? html`<div class="tiny mono">by ${d.financing.heldBy}</div>` : ''}</div>
        <div class="timeline">${d.events.slice().reverse().map((x) => html`<div class="v"><b>${title(x.type.toLowerCase())}</b> <span class="tiny muted">${fmtTime(x.occurredAt)} · ${x.sourceTag}</span><div class="tiny mono">${short(x.actor, 44)}</div></div>`)}</div>`
        : html`<div class="banner info" style="margin-top:.8rem">The registry has never seen this invoice.</div>`);
    } catch (err) { mount(box, html`<div class="banner bad">${err.message}</div>`); }
  };
  el.querySelector('#cs').onsubmit = async (e) => {
    e.preventDefault();
    const box = el.querySelector('#csout');
    try {
      const c = await pubGet(`/btn-registry/consents/${encodeURIComponent(e.target.id.value.trim())}`);
      mount(box, html`<table class="kv small" style="margin-top:.8rem"><tr><td>Status</td><td>${pill(c.status === 'active' ? 'valid' : 'revoked', c.status)}</td></tr><tr><td>Type</td><td>${c.consentType}</td></tr><tr><td>Purpose</td><td>${c.purposeCode || '—'}</td></tr>
        <tr><td>Valid</td><td>${fmtDate(c.validFrom)} to ${fmtDate(c.validUntil)}</td></tr>${c.maxUses ? html`<tr><td>Uses</td><td>${c.useCount} of ${c.maxUses}</td></tr>` : ''}<tr><td>Verifier</td><td class="mono tiny">${c.verifier}</td></tr><tr><td>Receipt fingerprint</td><td class="mono tiny">${c.receiptHash}</td></tr></table>`);
    } catch (err) { mount(box, html`<div class="banner bad">${err.message}</div>`); }
  };
}

// ================================================================== Open protocols (admin): what this server speaks, with live checks
export async function protocols(el) {
  const [{ issuers }, { verifiers }] = await Promise.all([get('/api/issuer/issuers'), get('/api/verifier/verifiers')]);
  const o = location.origin;
  const rows = [
    ['W3C VC Data Model 2.0', 'Credential format, four securing options: SD-JWT, IETF SD-JWT VC, VC-JOSE-COSE (JWT), Data Integrity (JSON-LD)', null],
    ['OpenID4VCI 1.0', 'Issuer metadata, PAR, authorize, token, nonce, credential, deferred, notification', issuers[0] ? `${o}/.well-known/openid-credential-issuer/issuers/${issuers[0].slug}` : null],
    ['OAuth 2.0 AS metadata (RFC 8414), DPoP (RFC 9449), PKCE (RFC 7636), PAR (RFC 9126)', 'Used by the authorization code flow', issuers[0] ? `${o}/.well-known/oauth-authorization-server/issuers/${issuers[0].slug}` : null],
    ['OAuth Client Attestation (wallet attestation)', 'This server is the wallet provider; issuers can require attestation', `${o}/wallet-provider/did.json`],
    ['OpenID4VP 1.0 + DCQL', 'All client_id prefixes, direct_post and direct_post.jwt, transaction data, request_uri_method=post', null],
    ['SIOPv2', 'Sign in with the wallet (id_token), no credentials shared', null],
    ['W3C Digital Credentials API', 'Verifier page asks a browser/OS wallet when the browser supports it', null],
    ['DIF Presentation Exchange 2.0', 'For older verifiers and wallets', null],
    ['IETF Token Status List', 'Status for SD-JWT VC (2 bits: valid, revoked, suspended)', issuers[0] ? `${o}/issuers/${issuers[0].slug}/token-status` : null],
    ['W3C Bitstring Status List', 'Status for W3C VCs', issuers[0] ? `${o}/issuers/${issuers[0].slug}/status/revocation` : null],
    ['SD-JWT VC Type Metadata, JWT VC Issuer Metadata', 'vct definitions and issuer keys', `${o}/vct/InvoiceCredential`],
    ['did:web, did:key, did:jwk', 'Identifiers (did:key / did:jwk resolved locally)', null],
    ['ToIP TRQP v2.0', 'Who may issue / verify / provide wallets', `${o}/trqp/metadata`],
    ['OpenID Federation 1.0', 'Trust Anchor, entity statements, trust marks, resolve', `${o}/.well-known/openid-federation`],
    ['DIF DID Configuration (Linked Domains)', 'Proves our DIDs belong to this domain', `${o}/.well-known/did-configuration.json`],
    ['X.509 (test CA)', 'Issuer x5c for SD-JWT VC; verifier x509_san_dns / x509_hash', null],
    ['UN Transparency Protocol', 'Identity Anchor, traceability events, identity resolver (linkset)', `${o}/idr/iec/DEMO123456`],
    ['BTN Event Registry', 'Signed BTNTradeEvents, consent registry, financing lock', `${o}/btn-registry/event-types`],
  ];
  mount(el, html`<div class="page-head"><div><h1>Open protocols</h1><p class="muted">What this server speaks, where to find it, and live checks of the trust frameworks. Full list with versions and limits: docs/PROTOCOLS.md.</p></div></div>
    <div class="card scroll"><table><tr><th>Standard</th><th>Used for</th><th>Try it</th></tr>${rows.map(([n, d, u]) => html`<tr><td><b>${n}</b></td><td class="small">${d}</td><td class="small">${u ? html`<a href="${u}" target="_blank" rel="noopener">open</a>` : '—'}</td></tr>`)}</table></div>
    <div class="card"><h2>Trust checks for each issuer and bank</h2><p class="small muted">OpenID Federation: builds the chain entity → BTN Trust Anchor and checks every signature and trust mark. Linked domain: checks the DID Configuration.</p>
      <table id="tc"><tr><th>Entity</th><th>Federation chain</th><th>Trust marks</th><th>Linked domain</th></tr>
      ${[...issuers.map((i) => ({ name: i.name, eid: `${o}/issuers/${i.slug}`, did: i.did })), ...verifiers.map((v) => ({ name: v.name, eid: `${o}/verifiers/${v.slug}`, did: v.did }))].map((x) => html`<tr data-eid="${x.eid}" data-did="${x.did}"><td>${x.name}<div class="tiny mono">${x.eid}</div></td><td class="fc">…</td><td class="tm">…</td><td class="ld">…</td></tr>`)}</table></div>
    <div class="card"><h2>Ask the trust registry (TRQP)</h2><form id="trqp" class="grid g3"><label>Entity DID<input name="entity" value="${issuers[0]?.did || ''}"></label>
      <label>Action<select name="action"><option>issue</option><option>verify</option><option>provide-wallet</option><option>anchor</option></select></label><label>Resource<input name="resource" value="InvoiceCredential"></label>
      <button class="btn primary" type="submit">Ask</button></form><div id="trqpout"></div></div>`);
  for (const tr of el.querySelectorAll('#tc tr[data-eid]')) {
    post('/api/trust/federation/verify', { entityId: tr.dataset.eid }).then((r) => {
      tr.querySelector('.fc').innerHTML = r.ok ? '<span class="pill valid">chain valid</span>' : `<span class="pill revoked" title="${(r.detail || '').replace(/"/g, '')}">no chain</span>`;
      tr.querySelector('.tm').textContent = (r.trustMarks || []).map((t) => t.split('/').pop()).join(', ') || '—';
    }).catch(() => { tr.querySelector('.fc').textContent = 'error'; });
    post('/api/trust/linked-domain', { did: tr.dataset.did }).then((r) => { tr.querySelector('.ld').innerHTML = r.linked ? '<span class="pill valid">linked</span>' : '<span class="pill revoked">not linked</span>'; });
  }
  el.querySelector('#trqp').onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const r = await pubPost('/trqp/authorization', { entity_id: f.entity.value.trim(), action: f.action.value, resource: f.resource.value.trim() || null });
    mount(el.querySelector('#trqpout'), html`<div class="banner ${r.authorized ? 'ok' : 'warn'}" style="margin-top:.6rem"><b>${r.authorized ? 'Authorized' : 'Not authorized'}</b>: ${r.message}</div>`);
  };
}
