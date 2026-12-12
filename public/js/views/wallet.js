import { get, post, del } from '../api.js';
import { html, mount, bind, toast, copy, modal, pill, checksList, fmtDate, fmtTime, short, title, money, esc, raw, icon } from '../ui.js';
import { S, wallet, typeLabel } from '../state.js';
import { moveModal } from './exchange.js';
import { scanQr, routeLink, classifyLink, unwrap } from '../scan.js';

const FILE_EXT = { 'vc+sd-jwt': 'sd-jwt', 'dc+sd-jwt': 'sd-jwt', jwt_vc_json: 'jwt', ldp_vc: 'jsonld', mso_mdoc: 'mdoc' };
// The wallet was opened in a pop-up by a website (web SDK): tell it the outcome, then close.
// Only the outcome travels (no credential data), and only to the origin that opened us.
export function tellOpener(ctx, message) {
  const back = ctx?.query?.get?.('return_origin');
  if (!back || !window.opener || !/^https?:\/\//.test(back)) return;
  try { window.opener.postMessage({ source: 'btn-open-wallet', ...message }, back); } catch { /* opener gone */ }
  setTimeout(() => { try { window.close(); } catch { /* not ours to close */ } }, 2500);
}
export function downloadText(name, text, type = 'text/plain') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}

const wp = () => `/api/wallets/${wallet().id}`;
const STEPS = [
  ['IECDIACredential', 'IEC DIA', 'Who you are', 'Issued by DGFT'],
  ['DSACredential', 'DSA', 'Who may sign for you', 'Issued by a signing authority'],
  ['InvoiceCredential', 'Invoice VC', 'What you are selling', 'Issued by the invoice source'],
  ['ShippingBillCredential', 'Shipping Bill VC', 'Proof the goods shipped', 'Issued by Customs'],
];
const val = (v) => (v && typeof v === 'object' ? JSON.stringify(v) : String(v));

// ------------------------------------------------------------------ home
export async function home(el) {
  const [{ credentials }, { notifications }, info] = await Promise.all([get(`${wp()}/credentials`), get(`${wp()}/notifications`), get(wp())]);
  const w = info.wallet;
  const me = info.members.find((m) => m.user_id === S.user.id);
  const by = (t) => credentials.filter((c) => c.type === t);
  const attention = credentials.filter((c) => !['valid'].includes(c.status));
  const ready = STEPS.slice(0, 3).every(([t]) => by(t).some((c) => c.status === 'valid'));
  mount(el, html`
    <div class="page-head"><div><h1>Welcome, ${S.user.name.split(' ')[0]}</h1><p class="muted">Your credentials for ${w.name}, in one place.</p></div>
      <div class="row"><button class="btn" data-act="scan">Scan a QR code</button><a class="btn primary" href="#/present">Share credentials</a></div></div>
    <details class="card"><summary>Open a link from an issuer, a bank, another wallet or an app</summary>
      <form data-form="openlink" class="row" style="margin-top:.5rem"><input name="link" required placeholder="openid-credential-offer://… · openid4vp://… · https://…" style="flex:1"><button class="btn" type="submit">Open</button></form>
      <p class="tiny muted">Works with OpenID4VCI offers and OpenID4VP requests from any standard wallet, issuer or verifier (also haip://, eudi-openid4vp://, mdoc-openid4vp:// links), and BTN proof links.</p></details>
    ${ready ? html`<div class="banner ok"><b>You are ready to apply for invoice financing.</b> You hold a valid IEC DIA, DSA and Invoice VC${by('ShippingBillCredential').some((c) => c.status === 'valid') ? ' and Shipping Bill VC' : ''}.</div>`
      : html`<div class="banner info"><b>Collect your credentials to get financing-ready.</b> Each one is issued by someone else (DGFT, a signing authority, the invoice source, Customs). Open the offer link they give you under <a href="#/receive">Receive a credential</a>.</div>`}
    <div class="journey" style="margin-bottom:1rem">
      ${STEPS.map(([t, name, what, who], i) => { const list = by(t); const ok = list.some((c) => c.status === 'valid');
        return html`<div class="step ${ok ? 'done' : 'todo'}"><div class="n">Step ${i + 1}</div><b>${name}</b><div class="small muted">${what}</div>
          <div style="margin-top:.4rem">${list.length ? html`${pill(list[0].status)} <span class="small muted">${list.length > 1 ? `${list.length} held` : ''}</span>` : html`<span class="pill">Not received</span>`}</div>
          <div class="tiny muted" style="margin-top:.3rem">${who}</div></div>`; })}
    </div>
    <div class="grid g2">
      <div class="card"><div class="row"><h2 class="sp">What needs your attention</h2><button class="btn small" data-act="readall">Mark all read</button></div>
        ${notifications.length ? html`<table>${notifications.slice(0, 12).map((n) => html`<tr><td style="width:1.2rem">${n.read_at ? '' : html`<span class="pill brand">new</span>`}</td><td>${n.message}<div class="tiny muted">${fmtTime(n.created_at)}</div></td>
          <td>${n.credential_id ? html`<a href="#/credentials/${n.credential_id}" class="small">Open</a>` : ''}</td></tr>`)}</table>` : html`<div class="empty">Nothing yet. Alerts about status changes, new versions and credit or debit notes will appear here.</div>`}
        ${attention.length ? html`<p class="small muted">${attention.length} credential(s) are not currently valid.</p>` : ''}
      </div>
      <div class="card"><h2>Your wallet identity</h2>
        <table class="kv"><tr><td>Entity</td><td>${w.name}</td></tr><tr><td>IEC</td><td>${w.iec || '—'}</td></tr>
        <tr><td>Your role</td><td>${info.role}</td></tr>
        <tr><td>Wallet DID</td><td class="mono">${w.did}</td></tr>
        <tr><td>Your signer DID</td><td class="mono">${me?.sub_did || '—'}</td></tr></table>
        <p class="tiny muted">The wallet DID identifies the entity. Each person who signs on its behalf has their own sub-DID, so a signing authorisation (DSA) can be tied to one named person.</p>
      </div>
    </div>`);
  bind(el, {
    scan: async () => { const t = await scanQr(); if (t) routeLink(t); },
    openlink: async (_f, d) => routeLink(d.link),
    readall: async () => { await post(`${wp()}/notifications/read`); toast('Marked as read', 'ok'); home(el); } });
}

// ------------------------------------------------------------------ credentials
export async function credentialsList(el, ctx) {
  const type = ctx.query.get('type') || '';
  const hist = ctx.query.get('history') === '1';
  const { credentials } = await get(`${wp()}/credentials?history=${hist ? 1 : 0}${type ? `&type=${type}` : ''}`);
  const all = (await get(`${wp()}/credentials?history=0`)).credentials;
  const types = [...new Set(all.map((c) => c.type))];
  mount(el, html`
    <div class="page-head"><div><h1>Credentials</h1><p class="muted">Stored exactly as the issuer signed them. The wallet never edits or re-signs them.</p></div>
      <a class="btn primary" href="#/receive">Receive a credential</a></div>
    <div class="row" style="margin-bottom:1rem">
      <a class="btn small ${!type ? 'primary' : ''}" href="#/credentials${hist ? '?history=1' : ''}">All</a>
      ${types.map((t) => html`<a class="btn small ${type === t ? 'primary' : ''}" href="#/credentials?type=${t}${hist ? '&history=1' : ''}">${typeLabel(t)}</a>`)}
      <span class="sp"></span>
      <a class="small" href="#/credentials?${type ? `type=${type}&` : ''}history=${hist ? 0 : 1}">${hist ? 'Hide earlier versions' : 'Show earlier versions'}</a></div>
    ${credentials.length ? html`<div class="grid g3">${credentials.map((c) => html`<a class="cred ${c.current ? '' : 'dim'}" href="#/credentials/${c.id}">
      <div class="row"><span class="pill brand">${typeLabel(c.type)}</span>${c.version > 1 || !c.current ? html`<span class="pill old">v${c.version}</span>` : ''}<span class="pill">${FMT_SHORT[c.format] || 'SD-JWT'}</span><span class="sp"></span>${pill(c.status)}</div>
      <div class="t" style="margin-top:.5rem">${c.summary.title}</div><div class="s">${c.summary.subtitle}</div>
      <div class="tiny muted">Valid until ${fmtDate(c.validUntil)} · checked ${fmtTime(c.lastCheckedAt)}</div></a>`)}</div>`
      : html`<div class="card empty">No credentials yet. Use <a href="#/receive">Receive a credential</a> and paste the offer link from the issuer.</div>`}`);
}

export async function credentialDetail(el, ctx) {
  const id = ctx.params[0];
  const { credential: c } = await get(`${wp()}/credentials/${id}`);
  const info = await get(wp());
  const owner = info.role === 'owner';
  const canMove = c.status === 'valid' && c.current !== false && (owner || (info.role === 'signer' && c.holderMemberId === S.user.id));
  const sd = new Set(c.typeInfo.sdClaims);
  const claims = Object.entries(c.claims).filter(([k]) => k !== 'id');
  const checks = c.statusDetail?.checks || [];
  mount(el, html`
    <p class="small"><a href="#/credentials">← Credentials</a></p>
    <div class="page-head"><div><div class="row"><span class="pill brand">${typeLabel(c.type)}</span>${pill(c.status)}<span class="pill" title="${FORMAT_LABEL[c.format] || ''}">${FMT_SHORT[c.format] || 'SD-JWT'}</span>${c.copies > 1 ? html`<span class="pill">${c.copies} copies</span>` : ''}${c.version > 1 || c.history?.length > 1 ? html`<span class="pill old">version ${c.version}</span>` : ''}</div>
      <h1 style="margin-top:.4rem">${c.summary.title}</h1><p class="muted">${c.summary.subtitle}</p></div>
      <div class="row">${canMove ? html`<button class="btn" data-act="move">Move to another wallet</button>` : ''}<button class="btn" data-act="refresh">Check status now</button></div></div>
    ${c.status === 'superseded' ? html`<div class="banner warn"><b>This is an earlier version.</b> The issuer has issued a newer one. Older versions are kept for your records but cannot be shared.</div>` : ''}
    ${['revoked', 'suspended', 'expired'].includes(c.status) ? html`<div class="banner bad"><b>This credential is ${c.status}.</b> It cannot be shared with a bank. Contact the issuer.</div>` : ''}
    ${c.status === 'untrusted' ? html`<div class="banner warn"><b>The issuer is not in the trust registry.</b> The signature is genuine, but banks relying on the registry will not accept it.</div>` : ''}
    ${c.derived ? html`<div class="card"><h2>Net value after credit and debit notes</h2>
      <div class="row"><div class="stat"><b>${money(c.derived.netValue, c.derived.currency)}</b><span>Derived value (invoice ${money(c.claims.invoiceValue, c.claims.currency)})</span></div></div>
      ${c.derived.notes.length ? html`<table style="margin-top:.6rem"><tr><th>Note</th><th>Type</th><th>Amount</th><th>Status</th></tr>${c.derived.notes.map((n) => html`<tr><td><a href="#/credentials/${n.id}">${n.noteNumber}</a></td><td>${n.type === 'CreditNoteCredential' ? 'Credit (reduces)' : 'Debit (increases)'}</td><td>${money(n.amount, n.currency)}</td><td>${pill(n.status)}</td></tr>`)}</table>` : html`<p class="muted small">No credit or debit notes held for this invoice.</p>`}
      <p class="tiny muted">${c.derived.label}</p></div>` : ''}
    <div class="grid g2">
      <div class="card"><h2>Details</h2><table class="kv">${claims.map(([k, v]) => html`<tr><td>${title(k)}</td><td>${val(v)}${sd.has(k) ? html`<span class="sdtag" title="You choose whether to reveal this when sharing">can be hidden</span>` : ''}</td></tr>`)}</table>
        <p class="tiny muted">Details marked “can be hidden” are shared only if you tick them when sharing. Everything else is always visible to the bank that receives this credential.</p></div>
      <div class="card"><h2>Is it trustworthy?</h2>${checks.length ? checksList(checks) : html`<p class="muted">No checks recorded.</p>`}
        <p class="tiny muted">Last checked ${fmtTime(c.lastCheckedAt)}. The wallet re-checks automatically every few minutes and just before each share.</p></div>
    </div>
    <div class="grid g2">
      ${c.history && c.history.length > 1 ? html`<div class="card"><h2>Version history</h2><div class="timeline">${c.history.map((v) => html`<div class="v ${v.current ? 'cur' : ''}"><a href="#/credentials/${v.id}">Version ${v.version}</a> ${pill(v.status)} <span class="tiny muted">received ${fmtDate(v.receivedAt)}</span></div>`)}</div>
        <p class="tiny muted">A correction is a new credential from the issuer. The earlier one is kept, marked replaced.</p></div>` : ''}
      <div class="card"><h2>Linked credentials</h2>${c.related.length ? html`<table>${c.related.map((r) => html`<tr><td><a href="#/credentials/${r.id}">${typeLabel(r.type)}: ${r.summary.title}</a><div class="tiny muted">via ${r.link}</div></td><td>${pill(r.status)}</td></tr>`)}</table>` : html`<p class="muted small">Nothing linked yet. Credentials are linked automatically by IEC, invoice number and shipping bill number.</p>`}</div>
    </div>
    <details class="card"><summary>Technical details</summary>
      <table class="kv"><tr><td>Issuer</td><td class="mono">${c.issuer}</td></tr><tr><td>Held by (DID)</td><td class="mono">${c.holder}</td></tr><tr><td>Credential ID</td><td class="mono">${c.jti}</td></tr>
      <tr><td>Format</td><td>${FORMAT_LABEL[c.format] || c.format}</td></tr><tr><td>Received</td><td>${fmtTime(c.receivedAt)} (${c.source})</td></tr></table>
      ${owner ? html`<div class="row" style="margin-top:.6rem"><button class="btn small" data-act="export">Export credential</button><button class="btn small danger" data-act="delete">Remove from wallet</button></div>` : ''}
    </details>`);
  bind(el, {
    refresh: async () => { await post(`${wp()}/credentials/${id}/refresh`); toast('Status checked', 'ok'); credentialDetail(el, ctx); },
    move: async () => moveModal(id, () => {}),
    export: async () => { const r = await get(`${wp()}/credentials/${id}/export`); const m = modal(html`<h2>Export credential</h2><p class="small muted">This is the credential exactly as issued. Anyone holding it with the full disclosures can see all its details, so keep it private.</p><p class="tiny muted">Format: ${FORMAT_LABEL[r.format] || r.format}. Other standard wallets can import this file.</p><div class="codebox">${typeof r.credential === 'string' ? r.credential : JSON.stringify(r.credential, null, 2)}</div><div class="row end" style="margin-top:.8rem"><button class="btn" data-act="cp">Copy</button><button class="btn" data-act="dl">Download file</button><button class="btn primary" data-close-btn>Close</button></div>`);
      const text = typeof r.credential === 'string' ? r.credential : JSON.stringify(r.credential, null, 2);
      m.el.querySelector('[data-act=cp]').onclick = () => copy(text);
      m.el.querySelector('[data-act=dl]').onclick = () => downloadText(`${c.type}-${String(c.jti).slice(-8)}.${FILE_EXT[r.format] || 'txt'}`, text, r.format === 'ldp_vc' ? 'application/vc+ld+json' : 'text/plain'); },
    delete: async () => { if (!confirm('Remove this credential from the wallet? The issuer still holds its own record.')) return; await del(`${wp()}/credentials/${id}`); toast('Removed', 'ok'); location.hash = '#/credentials'; },
  });
}

// ------------------------------------------------------------------ receive
const FMT_SHORT = { 'vc+sd-jwt': 'SD-JWT', 'dc+sd-jwt': 'SD-JWT VC', jwt_vc_json: 'JWT VC', ldp_vc: 'JSON-LD', mso_mdoc: 'mdoc' };
export const FORMAT_LABEL = { mso_mdoc: 'ISO mdoc, EU wallets (selective)', 'vc+sd-jwt': 'W3C VC as SD-JWT (selective)', 'dc+sd-jwt': 'IETF SD-JWT VC, EU/HAIP (selective)', jwt_vc_json: 'W3C VC as JWT (all details shown)', ldp_vc: 'W3C VC JSON-LD, Data Integrity (all details shown)' };
export async function receive(el, ctx) {
  const offer = ctx.query.get('offer') || '';
  const importPreset = ctx.query.get('credential') || '';
  const info = await get(wp());
  const members = info.members;
  mount(el, html`
    <div class="page-head"><div><h1>Receive a credential</h1><p class="muted">Issuers (DGFT, Customs, the invoice source, a signing authority) give you an offer link or QR code. Paste the link here and the wallet collects the credential for you.</p></div></div>
    <div class="card"><form data-form="receive">
      <label>Offer link<textarea name="offer" required placeholder="https://… or openid-credential-offer://…" style="min-height:70px">${offer}</textarea></label>
      <div class="row" style="margin:-.2rem 0 .4rem"><button class="btn small" type="button" data-act="scan">Scan QR code</button><span class="tiny muted">Works with offers from any OpenID4VCI 1.0 issuer.</span></div>
      <label>If this is a signing authorisation (DSA), who is it for? <span class="hint">Other credentials ignore this.</span>
        <select name="signerUserId">${members.filter((m) => m.role !== 'viewer').map((m) => html`<option value="${m.user_id}" ${m.user_id === S.user.id ? 'selected' : ''}>${m.name}${m.user_id === S.user.id ? ' (me)' : ''} — ${m.designation || m.role}</option>`)}</select></label>
      <details style="margin-top:.6rem"><summary class="small">Options (format, copies, PIN, sign-in)</summary>
        <div class="grid g2" style="margin-top:.5rem">
          <label>Format <span class="hint">(if the issuer offers several)</span><select name="format"><option value="">Issuer's choice</option>${Object.entries(FORMAT_LABEL).map(([k, v]) => html`<option value="${k}">${v}</option>`)}</select></label>
          <label>Copies <span class="hint">(batch issuance: a different copy is used for each share, so verifiers cannot link them by signature)</span><input type="number" name="copies" min="1" max="10" value="1"></label>
          <label>PIN from the issuer <span class="hint">(only if the issuer gave you one)</span><input name="txCode" inputmode="numeric" maxlength="8"></label>
          <label>How to collect<select name="flow"><option value="auto">Use the offer code (pre-authorised)</option><option value="authorization_code">Sign in at the issuer (authorization code, PAR, PKCE)</option></select></label>
        </div></details>
      <div class="row" style="margin-top:1rem"><button class="btn primary" type="submit">Add to my wallet</button></div>
    </form><div id="rcv"></div></div>
    <div id="pending"></div>
    <details class="card" ${importPreset ? 'open' : ''}><summary>I already have a credential file (from another wallet, a backup, or an app)</summary>
      <p class="small muted">Accepted: SD-JWT and SD-JWT VC, JWT VC, JSON-LD VC (Data Integrity), ISO mdoc, and files with several credentials (a JSON list or a presentation). Each one is checked before it is stored.
      A credential issued to another wallet's key cannot be shared from here; for those, use “Move to another wallet” in the old wallet so the issuer re-issues it to you.</p>
      <form data-form="import"><label>Credential<textarea name="credential" placeholder="eyJ…~…~  or  { … }  or an mdoc">${importPreset}</textarea></label>
        <label>…or choose files<input type="file" name="files" multiple accept=".sd-jwt,.jwt,.json,.jsonld,.mdoc,.txt,.vc,application/json,text/plain"></label>
        <button class="btn" type="submit">Check and import</button></form><div id="imp"></div></details>`);
  async function showPending() {
    const { pending } = await get(`${wp()}/pending`);
    const open = pending.filter((p) => p.status === 'waiting');
    mount(el.querySelector('#pending'), pending.length ? html`<div class="card"><div class="row"><h2 class="sp">Being prepared by the issuer</h2>${open.length ? html`<button class="btn small" data-act="collect">Check now</button>` : ''}</div>
      <table>${pending.map((p) => html`<tr><td>${typeLabel(p.type)}</td><td class="small">${FORMAT_LABEL[p.format] || p.format}</td><td class="small mono">${p.issuer_base}</td><td>${pill(p.status === 'received' ? 'valid' : p.status === 'failed' ? 'revoked' : 'pending', p.status)}${p.note ? html`<div class="tiny muted">${p.note}</div>` : ''}</td></tr>`)}</table>
      <p class="tiny muted">Deferred issuance (OpenID4VCI): the wallet collects these automatically every minute.</p></div>` : '');
  }
  showPending();
  const done = (c) => { tellOpener(ctx, { type: 'btn:credential', status: 'received', credentialType: c.type }); toast('Credential added', 'ok'); mount(el.querySelector('#rcv'), html`<div class="banner ok" style="margin-top:1rem"><b>${typeLabel(c.type)} received.</b> ${c.summary.title} · ${pill(c.status)}<br><a href="#/credentials/${c.id}">Open it</a></div>`); };
  bind(el, {
    receive: async (f, d) => {
      try {
        const r = await post(`${wp()}/receive`, { offer: d.offer, signerUserId: d.signerUserId, format: d.format || undefined, copies: Number(d.copies) || 1, txCode: d.txCode || undefined, flow: d.flow });
        if (r.pending) { toast('The issuer is still preparing it', 'ok'); showPending(); return; }
        done(r.credential);
      } catch (e) {
        if (e.code === 'tx_code_required') { f.querySelector('details').open = true; f.txCode.focus(); }
        throw e;
      }
    },
    collect: async () => { const r = await post(`${wp()}/pending/collect`); toast(`${r.collected} collected`, 'ok'); showPending(); },
    scan: async () => { const t = await scanQr({ title: 'Scan the offer QR code' }); if (!t) return; const c = classifyLink(t);
      if (c.kind === 'offer') { el.querySelector('[name=offer]').value = unwrap('offer', c.value); el.querySelector('[data-form=receive] button[type=submit]').click(); } else routeLink(t); },
    import: async (f, d) => {
      const texts = [];
      if (d.credential?.trim()) texts.push(d.credential.trim());
      for (const file of f.files.files) texts.push((await file.text()).trim());
      if (!texts.length) throw new Error('Paste a credential or choose a file');
      const results = [];
      for (const t of texts) {
        try { results.push(...(await post(`${wp()}/import`, { credential: t })).results); } catch (e) { results.push({ ok: false, error: e.message }); }
      }
      const okN = results.filter((r) => r.ok).length;
      toast(`${okN} of ${results.length} imported`, okN ? 'ok' : 'bad');
      mount(el.querySelector('#imp'), html`<table style="margin-top:.6rem">${results.map((r) => html`<tr><td>${r.ok ? icon(true) : icon(false)}</td><td>${r.ok ? html`<a href="#/credentials/${r.credential.id}">${typeLabel(r.credential.type)}: ${r.credential.summary.title}</a> ${pill(r.credential.status)}` : html`<b>${r.format || 'Not imported'}</b><div class="small muted">${r.error}</div>`}</td></tr>`)}</table>`);
    },
  });
  if (importPreset) el.querySelector('[data-form=import] textarea').scrollIntoView();
}

// ------------------------------------------------------------------ present (share with a bank)
export async function present(el, ctx) {
  const preset = ctx.query.get('request_uri') || '';
  let inbox = [];
  try { inbox = (await get(`${wp()}/inbox`)).requests; } catch { /* viewers */ }
  const pending = inbox.filter((r) => r.status === 'pending');
  const INBOX = { pending: 'Waiting for you', answered: 'Answered', answered_auto: 'Answered automatically', declined: 'Declined', expired: 'Expired', failed: 'Failed' };
  mount(el, html`
    <div class="page-head"><div><h1>Requests to share</h1><p class="muted">When a bank, buyer or app asks for your credentials, you see exactly who is asking, why, and what they want. You decide what to share, and on what terms.</p></div>
      <a class="btn" href="#/proofs">Create a proof yourself</a></div>
    ${pending.length ? html`<div class="card"><h2>Waiting for you (${pending.length})</h2><table>${pending.map((r) => html`<tr><td><b>${r.verifier_name}</b><div class="tiny muted mono">${r.verifier_did}</div></td><td>${r.purpose}${r.note ? html`<div class="tiny muted">${r.note}</div>` : ''}</td><td class="small">${fmtTime(r.received_at)}</td>
      <td><button class="btn small primary" data-act="review" data-uri="${r.request_uri}">Review</button></td></tr>`)}</table></div>` : ''}
    <div class="card"><form data-form="resolve"><label>Request link <span class="hint">(from a bank, buyer or another wallet)</span><textarea name="request" required style="min-height:60px" placeholder="https://…/requests/…/object">${preset}</textarea></label>
      <div class="row"><button class="btn primary" type="submit">Review request</button><button class="btn" type="button" data-act="scan">Scan QR code</button><span class="tiny muted">Works with OpenID4VP 1.0 requests from any verifier.</span></div></form></div><div id="req"></div>
    ${inbox.length > pending.length ? html`<details class="card"><summary>Earlier requests (${inbox.length - pending.length})</summary><table>${inbox.filter((r) => r.status !== 'pending').map((r) => html`<tr><td>${r.verifier_name}</td><td class="small">${r.purpose}</td><td class="small">${fmtTime(r.received_at)}</td><td><span class="pill ${r.status === 'answered_auto' ? 'valid' : ''}">${INBOX[r.status] || r.status}</span></td></tr>`)}</table></details>` : ''}`);
  const box = el.querySelector('#req');
  let currentRequest = '';
  const showResult = (r) => mount(box, html`<div class="card"><div class="banner ${r.verifier?.accepted ? 'ok' : 'warn'}"><b>${r.verifier?.accepted ? 'Shared. Their checks passed.' : 'Shared, but their checks did not pass.'}</b><br>
    ${r.verifier?.accepted ? 'The bank can now take this to credit review. You can withdraw this permission any time under “Permissions given”.' : 'See the bank’s response for the reason. Nothing is lost: you can correct the problem and share again.'}</div>
    <div class="row"><a class="btn" href="#/consents">View permissions given</a>${/^https?:\/\//.test(r.verifier?.redirect_uri || "") ? html`<a class="btn primary" href="${r.verifier.redirect_uri}" rel="noopener">Return to ${lastResolved?.verifier?.name || 'the verifier'}</a>` : ''}</div></div>`);

  async function resolve(request) {
    currentRequest = request;
    const r = await post(`${wp()}/presentations/resolve`, { request });
    lastResolved = r;
    const expired = r.expiresAt && new Date(r.expiresAt) < new Date();
    if (r.kind === 'login') {
      mount(box, html`<div class="card"><h2>${r.verifier.name} asks you to sign in with your wallet</h2>
        <p class="small">No credentials are shared. Your wallet signs a one-time statement (SIOPv2 id_token) proving it controls the identifier you choose.</p>
        ${!r.verifier.verified ? html`<div class="banner warn">This verifier did not prove who it is.</div>` : html`<p class="tiny muted">${r.verifier.trust}</p>`}
        <div class="row"><button class="btn primary" data-act="login" data-as="entity">Sign in as the company</button><button class="btn" data-act="login" data-as="person">Sign in as me</button><button class="btn" data-act="login" data-as="pairwise">Sign in privately</button></div>
        <p class="tiny muted">"Sign in privately" uses a different identifier for every site, so sites cannot link you to each other.</p></div>`);
      return;
    }
    const ask = r.consentRequest || {};
    const ct = ask.type && r.consentTypes[ask.type] ? ask.type : 'one_time';
    const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
    mount(box, html`<form data-form="approve">
      <div class="card"><h2>${r.verifier.name} is asking</h2>
        <table class="kv"><tr><td>Purpose</td><td><b>${r.purpose}</b>${r.purposeLabel ? html` <span class="pill brand">${r.purposeLabel}</span>` : ''}</td></tr><tr><td>Verified identity</td><td class="mono">${r.verifier.did}</td></tr><tr><td>Request valid until</td><td>${fmtTime(r.expiresAt)}</td></tr>
        ${ask.type ? html`<tr><td>They ask for consent</td><td>${r.consentTypes[ask.type]?.label || ask.type}${ask.period_days ? `, ${ask.period_days} days` : ''}${ask.max_uses ? `, up to ${ask.max_uses} repeat requests` : ''}${ask.retention_days ? `, keep data ${ask.retention_days} days` : ''}</td></tr>` : ''}</table>
        <p class="tiny muted">${r.verifier.verified ? html`Identity checked: ${r.verifier.trust}. ` : ''}You may give less than they ask for, never more.
          Protocol: OpenID4VP · ${r.protocol.legacyPE ? 'Presentation Exchange' : 'DCQL'} · verifier ID ${r.protocol.clientIdPrefix} · answer ${r.protocol.encrypted ? 'encrypted (direct_post.jwt)' : 'direct_post'}</p></div>
      ${!r.verifier.verified ? html`<div class="banner warn"><b>This verifier did not prove who it is</b> (unsigned request). Share only if you know where this link came from.</div>` : ''}
      ${r.verifier.business?.verified ? html`<div class="banner ok"><b>Verified business: ${r.verifier.business.name || ''}</b> ${Object.entries(r.verifier.business.identifiers || {}).map(([k, v]) => `${k} ${v}`).join(' · ')}
        <div class="tiny">Proved with its ${r.verifier.business.type === 'EBWOIDCredential' ? 'EBWOID' : 'IEC DIA'} from ${r.verifier.business.issuerName || r.verifier.business.issuer}, bound to this request.${r.verifier.walletUnit?.verified ? ' Its wallet is attested by its provider.' : ''}</div></div>` : ''}
      ${r.verifier.registration?.verified ? html`<div class="banner ${r.verifier.registration.overAsking.length ? 'bad' : 'info'}"><b>Registered relying party: ${r.verifier.registration.legalName || r.verifier.registration.name}</b>
        <div class="tiny">Registered purpose: ${r.verifier.registration.purpose}. ${r.verifier.registration.overAsking.length ? `It asks for more than it is registered for: ${r.verifier.registration.overAsking.join(', ')}.` : 'It asks only for what it is registered for.'}</div></div>` : ''}
      ${(r.safety?.warnings || []).filter((x) => !/did not prove who it is/.test(x)).length ? html`<div class="banner bad"><b>Be careful with this request</b><ul class="small" style="margin:.3rem 0 0 1rem">${r.safety.warnings.filter((x) => !/did not prove who it is/.test(x)).map((x) => html`<li>${x}</li>`)}</ul>
        <div class="tiny">${r.safety.note} You will be asked to confirm it is you before anything is shared.</div></div>` : ''}
      ${r.safety?.firstContact ? html`<p class="tiny muted">First time this verifier asks you${r.safety.host ? ` (answers go to ${r.safety.host})` : ''}.</p>` : ''}
      ${r.transactions?.length ? html`<div class="card"><h2>You are also signing this</h2>${r.transactions.map((t) => html`<div class="banner info"><b>${t.product || t.type}</b>${t.financier ? ` with ${t.financier}` : ''}<br><span class="small">${t.statement || ''}</span><br><span class="tiny muted">Reference ${t.reference || ''}</span></div>`)}
        <p class="tiny muted">Your signature on the shared credential will include a fingerprint of this text (OpenID4VP transaction data), so it cannot be reused for anything else.</p></div>` : ''}
      ${r.standing ? html`<div class="banner info"><b>Your standing permission already covers this.</b> It runs until ${fmtDate(r.standing.until)}${r.standing.usesLeft != null ? ` with ${r.standing.usesLeft} automatic answer(s) left` : ''}. You can still review and answer by hand below.</div>` : ''}
      ${r.queries.map((q) => queryCard(q))}
      <div class="card"><h2>Your consent</h2>
        <p class="small muted">Choose how long and how often ${r.verifier.name} may rely on what you share. Your choice is signed by you and sent with the details as a consent receipt, and registered with the BTN Consent Registry so they can check it is still valid. You can withdraw it any time under “Permissions given”.</p>
        <div class="grid g3">${Object.entries(r.consentTypes).map(([k, t]) => html`<label class="card flat check" style="margin:0;cursor:pointer"><input type="radio" name="ctype" value="${k}" ${k === ct ? 'checked' : ''}><span><b>${t.label}</b><br><span class="tiny muted">${t.help}</span></span></label>`)}</div>
        <div class="grid g3" style="margin-top:.8rem">
          <label data-ct="time_bound standing">Valid until<input type="date" name="until" value="${day(ask.period_days || 90)}" min="${day(1)}" max="${day(365)}"></label>
          <label data-ct="standing">Starts on <span class="hint">(optional)</span><input type="date" name="from" min="${day(0)}"></label>
          <label data-ct="standing">Automatic answers allowed<input type="number" name="maxUses" min="1" max="100" value="${ask.max_uses || 12}"></label>
          <label>They must delete the data after <span class="hint">(days)</span><input type="number" name="retention" min="1" max="366" value="${ask.retention_days || r.retentionDays || 90}"></label>
        </div>
        <label class="check"><input type="checkbox" name="thirdParty"><span>Allow ${r.verifier.name} to pass these details to a third party for this purpose <span class="muted small">(for example its credit insurer or a co-lender). Off means they may not.</span></span></label>
        <label class="check"><input type="checkbox" name="crossBorder"><span>Allow the details to be stored or processed outside India</span></label>
        ${r.notify ? html`<label class="check"><input type="checkbox" name="allowUpdates" checked><span><b>Tell ${r.verifier.name} if something changes.</b> <span class="muted small">${r.notify.description} They are only told that a credential changed (for example a credit note, a corrected invoice or a revocation), never anything else.</span></span></label>` : ''}
      </div>
      <div class="card"><p class="small" id="csum"></p>
        <div class="row"><button class="btn primary" type="submit" ${expired ? 'disabled' : ''}>Share and sign consent</button><button class="btn" type="button" data-act="decline">Decline</button></div></div></form>`);
    syncConsent(r);
  }
  function syncConsent(r) {
    const f = el.querySelector('[data-form=approve]');
    if (!f) return;
    const t = f.querySelector('input[name=ctype]:checked')?.value || 'one_time';
    f.querySelectorAll('[data-ct]').forEach((x) => { x.hidden = !x.dataset.ct.split(' ').includes(t); });
    const until = f.until?.value; const uses = f.maxUses?.value; const ret = f.retention?.value;
    const what = { one_time: `use the selected details once, for “${r.purpose}”`, time_bound: `rely on the selected details for “${r.purpose}” until ${until}`,
      standing: `ask again for the same details for “${r.purpose}” until ${until}, up to ${uses} time(s); your wallet answers automatically and tells you each time` }[t];
    el.querySelector('#csum').textContent = `You allow ${r.verifier.name} to ${what}. They must delete the data within ${ret} days${f.thirdParty?.checked ? '' : ', and may not pass it on'}.`;
  }
  let lastResolved = null;
  function queryCard(q) {
    const usable = q.candidates.filter((c) => c.usable);
    return html`<div class="card" data-q="${q.id}"><div class="row"><h2 class="sp">${q.displayName}</h2>${q.required ? html`<span class="pill warn">required</span>` : html`<span class="pill">optional</span>`}</div>
      ${q.holderKind === 'signer' ? html`<p class="tiny muted">This proves you are authorised to sign for the exporter. Only a DSA issued to you can be used.</p>` : ''}
      ${q.formats?.length > 1 ? html`<p class="tiny muted">Accepted as: ${q.formats.map((f) => FMT_SHORT[f] || f).join(', ')}</p>` : ''}
      ${usable.some((c) => !c.selective) ? html`<p class="tiny muted">Note: a ${usable.filter((c) => !c.selective).map((c) => FMT_SHORT[c.format]).join('/')} credential cannot hide details; all its details are shared.</p>` : ''}
      ${usable.length ? html`<label>Which one?<select name="sel_${q.id}" data-q-select="${q.id}">${!q.required ? html`<option value="">Do not share</option>` : ''}${usable.map((c) => html`<option value="${c.id}">${c.claims.invoiceNumber || c.claims.shippingBillNumber || c.claims.delegateName || c.claims.legalName || c.jti.slice(-8)} (version ${c.version}, ${FMT_SHORT[c.format] || c.format})</option>`)}</select></label>
        ${usable.map((c, i) => html`<div data-cand="${q.id}:${c.id}" ${i ? 'hidden' : ''}><table class="kv" style="margin-top:.5rem">
          ${q.wanted.map((w) => { const hid = q.sdClaims.includes(w.name); return html`<tr><td>${title(w.name)}</td><td>${w.name in c.claims ? val(c.claims[w.name]) : html`<span class="muted">not in this credential</span>`}</td>
            <td style="width:9rem">${w.required ? html`<span class="small muted">shared</span>` : html`<label class="check lite"><input type="checkbox" name="rev_${q.id}_${w.name}" data-claim="${w.name}">share it</label>`}</td></tr>`; })}</table>
          ${c.alwaysShared.length ? html`<p class="tiny muted">Always visible with this credential: ${c.alwaysShared.map(title).join(', ')}.</p>` : ''}</div>`)}`
        : html`<div class="banner warn" style="margin-top:.5rem"><b>${q.required ? 'You do not have a usable ' : 'No usable '}${q.displayName}.</b>
          <ul class="small">${q.candidates.length ? q.candidates.map((c) => html`<li>Version ${c.version}: ${c.reasons.join('; ')}</li>`) : html`<li>None in this wallet yet. <a href="#/receive">Receive one</a>.</li>`}</ul></div>`}
    </div>`;
  }

  el.addEventListener('input', (e) => { if (e.target.closest('[data-form=approve]') && lastResolved) syncConsent(lastResolved); });
  el.addEventListener('change', (e) => {
    if (e.target.closest('[data-form=approve]') && lastResolved) syncConsent(lastResolved);
    const s = e.target.closest('[data-q-select]');
    if (!s) return;
    el.querySelectorAll(`[data-cand^="${s.dataset.qSelect}:"]`).forEach((d) => { d.hidden = d.dataset.cand !== `${s.dataset.qSelect}:${s.value}`; });
  });
  bind(el, {
    resolve: async (_f, d) => resolve(d.request.trim()),
    login: async (t) => {
      const r = await post(`${wp()}/presentations/approve-login`, { request: currentRequest, as: t.dataset.as });
      mount(box, html`<div class="banner ${r.verifier?.accepted ? 'ok' : 'warn'}"><b>${r.verifier?.accepted ? 'Signed in.' : 'The verifier did not accept the sign-in.'}</b> As <span class="mono">${r.as}</span></div>`);
    },
    review: async (t) => { el.querySelector('textarea[name=request]').value = t.dataset.uri; await resolve(t.dataset.uri); el.querySelector('#req').scrollIntoView(); },
    approve: async (f, d) => {
      const selections = {};
      f.querySelectorAll('[data-q]').forEach((card) => {
        const q = card.dataset.q;
        const sel = card.querySelector('select');
        if (!sel || !sel.value) return;
        const reveal = [...card.querySelectorAll(`[data-cand$=":${sel.value}"] input[data-claim]:checked`)].map((i) => i.dataset.claim);
        selections[q] = { credentialId: sel.value, reveal };
      });
      const consent = { type: d.ctype, validUntil: d.until ? new Date(`${d.until}T23:59:59`).toISOString() : undefined, validFrom: d.from ? new Date(`${d.from}T00:00:00`).toISOString() : undefined,
        maxUses: Number(d.maxUses) || undefined, retentionDays: Number(d.retention) || undefined, thirdParty: !!d.thirdParty, crossBorder: !!d.crossBorder, allowUpdates: !!d.allowUpdates };
      const r = await post(`${wp()}/presentations/approve`, { request: currentRequest, selections, allowUpdates: !!d.allowUpdates, consent });
      showResult(r);
      tellOpener(ctx, { type: 'btn:presentation', status: 'shared', accepted: r.verifier?.accepted ?? null });
      window.scrollTo(0, 0);
    },
    decline: async () => { await post(`${wp()}/presentations/decline`, { request: currentRequest }); toast('Declined. Nothing was shared.', 'ok'); mount(box, html``); tellOpener(ctx, { type: 'btn:presentation', status: 'declined' }); },
    scan: async () => { const t = await scanQr({ title: 'Scan the request QR code' }); if (!t) return; const c = classifyLink(t);
      if (c.kind === 'request') { const v = unwrap('request', c.value); el.querySelector('[name=request]').value = v; await resolve(v); } else routeLink(t); },
  });
  if (preset) await resolve(preset).catch((e) => toast(e.message, 'bad'));
}

// ------------------------------------------------------------------ consents
const CHANNEL = { request: 'Answered a request', standing_auto: 'Automatic (standing permission)', proof_link: 'Proof link you created' };
export async function consents(el, ctx) {
  const { consents: all } = await get(`${wp()}/consents`);
  const tab = ctx?.query?.get('tab') || 'active';
  const top = all.filter((c) => !c.parentId);
  const isActive = (c) => c.status === 'granted';
  const rows = top.filter((c) => (tab === 'active' ? isActive(c) : tab === 'ended' ? !isActive(c) && c.status !== 'declined' : c.status === 'declined'));
  const n = (f) => top.filter(f).length;
  const left = (c) => (c.maxUses != null && c.type === 'standing' ? `${c.useCount} of ${c.maxUses} automatic answers used` : '');
  mount(el, html`<div class="page-head"><div><h1>Permissions given</h1><p class="muted">Every consent you give is signed by you, kept here, and registered with the BTN Consent Registry. Withdraw any of them at any time; the other side is told.</p></div></div>
    <div class="tabs"><a href="#/consents?tab=active" class="${tab === 'active' ? 'on' : ''}">Active (${n(isActive)})</a><a href="#/consents?tab=ended" class="${tab === 'ended' ? 'on' : ''}">Ended (${n((c) => !isActive(c) && c.status !== 'declined')})</a><a href="#/consents?tab=declined" class="${tab === 'declined' ? 'on' : ''}">Declined (${n((c) => c.status === 'declined')})</a></div>
    ${rows.length ? html`<div class="grid g2">${rows.map((c) => html`<div class="card" style="margin:0"><div class="row"><h3 class="sp" style="margin:0">${c.verifier}</h3><span class="pill brand">${c.typeLabel || 'Just this once'}</span>${pill(c.status === 'granted' ? 'active' : c.status)}</div>
      <p class="small" style="margin:.4rem 0"><b>${c.purpose || '—'}</b>${c.purposeLabel ? html` <span class="tiny muted">(${c.purposeLabel})</span>` : ''}</p>
      <div class="small">${(c.disclosed?.credentials || []).map((x) => html`<div><b>${typeLabel(x.type)}</b>: ${(x.shared || []).map(title).join(', ')}</div>`)}</div>
      <table class="kv small" style="margin-top:.5rem"><tr><td>Given</td><td>${fmtTime(c.createdAt)} · ${CHANNEL[c.channel] || c.channel}</td></tr>
        ${c.status !== 'declined' ? html`<tr><td>Valid</td><td>${fmtDate(c.validFrom)} to ${fmtDate(c.expiresAt)}</td></tr><tr><td>Limits</td><td>${[left(c), c.retentionDays ? `delete after ${c.retentionDays} days` : '', c.thirdParty ? 'may pass on' : 'may not pass on', c.crossBorder ? 'may go abroad' : 'stays in India', c.allowUpdates ? 'told of changes' : ''].filter(Boolean).join(' · ')}</td></tr>` : ''}</table>
      <div class="row" style="margin-top:.6rem">${c.status !== 'declined' ? html`<button class="btn small" data-act="open" data-id="${c.id}">Details and receipt</button>` : ''}${c.status === 'granted' ? html`<button class="btn small danger" data-act="revoke" data-id="${c.id}">Withdraw</button>` : ''}</div></div>`)}</div>`
      : html`<div class="card empty">${tab === 'active' ? 'No active permissions.' : 'Nothing here.'}</div>`}`);
  bind(el, {
    revoke: async (t) => { if (!confirm('Withdraw this permission? The other side is told through the BTN Consent Registry, and automatic answers stop.')) return; await post(`${wp()}/consents/${t.dataset.id}/revoke`); toast('Permission withdrawn', 'ok'); consents(el, ctx); },
    open: async (t) => consentModal(t.dataset.id, () => consents(el, ctx)),
  });
}

async function consentModal(id, refresh) {
  const { consent: c } = await get(`${wp()}/consents/${id}`);
  let reg = null;
  try { const r = await fetch(c.registry.statusUri); if (r.ok) reg = await r.json(); } catch { /* registry elsewhere */ }
  const p = c.receipt?.payload?.consent || {};
  const m = modal(html`<h2>Consent: ${c.verifier}</h2>
    <div class="row"><span class="pill brand">${c.typeLabel}</span>${pill(c.status === 'granted' ? 'active' : c.status)}${reg ? html`<span class="pill ${reg.status === 'active' ? 'valid' : 'revoked'}">BTN registry: ${reg.status}</span>` : html`<span class="pill">registry not checked</span>`}</div>
    <table class="kv small" style="margin-top:.6rem">
      <tr><td>Purpose</td><td>${c.purpose} ${c.purposeLabel ? `(${c.purposeLabel})` : ''}</td></tr>
      <tr><td>Given to</td><td>${c.verifier}<div class="tiny mono">${c.verifierId}</div></td></tr>
      <tr><td>Given by</td><td class="mono tiny">${p.grantedBy?.did || '—'}</td></tr>
      <tr><td>Period</td><td>${fmtTime(c.validFrom)} to ${fmtTime(c.expiresAt)}</td></tr>
      ${c.type === 'standing' ? html`<tr><td>Automatic answers</td><td>${c.useCount} used of ${c.maxUses}${c.lastUsedAt ? `, last ${fmtTime(c.lastUsedAt)}` : ''}</td></tr>` : ''}
      <tr><td>Keep data for</td><td>${c.retentionDays} days</td></tr>
      <tr><td>Pass on to others</td><td>${c.thirdParty ? 'Allowed' : 'Not allowed'}</td></tr>
      <tr><td>Outside India</td><td>${c.crossBorder ? 'Allowed' : 'Not allowed'}</td></tr>
      <tr><td>Change notices</td><td>${c.allowUpdates ? 'On' : 'Off'}</td></tr>
      <tr><td>Details covered</td><td>${(p.scope?.credentials || p.data || []).map((d) => html`<div><b>${typeLabel(d.type)}</b>: ${(d.claims || []).map(title).join(', ')}</div>`)}</td></tr>
    </table>
    ${c.shares.length ? html`<h3>Automatic answers under this permission</h3><table class="small">${c.shares.map((x) => html`<tr><td>${fmtTime(x.createdAt)}</td><td>${(x.disclosed?.credentials || []).map((d) => typeLabel(d.type)).join(', ')}</td><td>${pill(x.status === 'granted' ? 'active' : x.status)}</td></tr>`)}</table>` : ''}
    <h3>BTN events for this consent</h3>${c.registry.events.length ? html`<table class="small">${c.registry.events.map((e) => html`<tr><td>${title(e.type.toLowerCase())}</td><td>${fmtTime(e.at)}</td><td>${e.delivery === 'delivered' ? html`<span class="pill valid">in registry #${e.seq}</span>` : html`<span class="pill pending">${e.delivery}</span>`}</td></tr>`)}</table>` : html`<p class="small muted">None.</p>`}
    <details><summary>Signed consent receipt (technical)</summary>
      <p class="tiny muted">JWT, type btn-consent+jwt, signed with the consenting person's key. Fingerprint (SHA-256): <span class="mono">${c.receiptHash}</span></p>
      <div class="codebox">${JSON.stringify(c.receipt?.payload || {}, null, 2)}</div>
      <div class="row" style="margin-top:.4rem"><button class="btn small" data-act="cpr">Copy signed receipt</button></div></details>
    <div class="row end" style="margin-top:.8rem">${c.status === 'granted' ? html`<button class="btn danger" data-act="wd">Withdraw</button>` : ''}<button class="btn primary" data-close-btn>Close</button></div>`);
  const cp = m.el.querySelector('[data-act=cpr]'); if (cp) cp.onclick = () => copy(c.receiptJwt || '');
  const wd = m.el.querySelector('[data-act=wd]');
  if (wd) wd.onclick = async () => { if (!confirm('Withdraw this permission?')) return; try { await post(`${wp()}/consents/${id}/revoke`); toast('Permission withdrawn', 'ok'); m.close(); refresh(); } catch (e) { toast(e.message, 'bad'); } };
}

// ------------------------------------------------------------------ activity
export async function activity(el) {
  let events = [];
  let denied = false;
  try { events = (await get(`${wp()}/audit`)).events; } catch (e) { denied = e.status === 403; if (!denied) throw e; }
  mount(el, html`<div class="page-head"><div><h1>Activity log</h1><p class="muted">A tamper-evident record of everything that happened in this wallet. Each entry is chained to the one before it.</p></div></div>
    ${denied ? html`<div class="banner info">Only wallet owners can see the activity log.</div>` : html`<div class="card scroll"><table><tr><th>When</th><th>Who</th><th>What</th><th>Detail</th></tr>${events.map((e) => html`<tr><td class="small">${fmtTime(e.ts)}</td><td class="small">${e.actor}</td><td><b>${title(e.action.replace('.', ' '))}</b></td><td class="tiny mono">${short(JSON.stringify(e.detail), 120)}</td></tr>`)}</table></div>`}`);
}

// ------------------------------------------------------------------ team
export async function team(el) {
  const info = await get(wp());
  const owner = info.role === 'owner';
  mount(el, html`<div class="page-head"><div><h1>Team and signers</h1><p class="muted">People who act for ${info.wallet.name}. Each gets their own sub-DID, so a signing authorisation (DSA) can be issued to that person alone.</p></div></div>
    <div class="card scroll"><table><tr><th>Name</th><th>Role</th><th>Sub-DID</th><th></th></tr>
      ${info.members.map((m) => html`<tr><td><b>${m.name}</b><div class="tiny muted">${m.email}${m.designation ? ` · ${m.designation}` : ''}</div></td><td><span class="pill brand">${m.role}</span></td><td class="mono">${m.sub_did}</td>
      <td>${owner && m.user_id !== S.user.id ? html`<button class="btn small danger" data-act="rm" data-id="${m.user_id}">Remove</button>` : ''}</td></tr>`)}</table></div>
    ${owner ? html`<div class="card"><h2>Add a person</h2>
      <p class="small muted">Owners manage the wallet. Signers can receive their own DSA and share credentials with banks. Viewers can only look. Give the person the password you set; they can change it after signing in.</p>
      <form data-form="add"><div class="grid g2"><label>Name<input name="name" required minlength="2"></label><label>Email<input type="email" name="email" required></label>
      <label>Role<select name="role"><option value="signer">Signer</option><option value="viewer">Viewer</option><option value="owner">Owner</option></select></label>
      <label>Designation <span class="hint">(optional)</span><input name="designation" placeholder="e.g. Finance Manager"></label>
      <label>Starting password<input type="text" name="password" required minlength="10"></label></div><button class="btn primary" type="submit" style="margin-top:.8rem">Add person</button></form></div>` : ''}`);
  bind(el, {
    add: async (_f, d) => { await post(`${wp()}/members`, d); toast('Person added', 'ok'); team(el); },
    rm: async (t) => { if (!confirm('Remove this person from the wallet?')) return; await del(`${wp()}/members/${t.dataset.id}`); toast('Removed', 'ok'); team(el); },
  });
}

// ------------------------------------------------------------------ account
export async function account(el) {
  mount(el, html`<div class="page-head"><h1>My account</h1></div><div class="card" style="max-width:480px"><table class="kv"><tr><td>Name</td><td>${S.user.name}</td></tr><tr><td>Email</td><td>${S.user.email}</td></tr></table>
    <h2 style="margin-top:1rem">Change password</h2><form data-form="pw"><label>Current password<input type="password" name="current" required autocomplete="current-password"></label>
    <label>New password<input type="password" name="next" required minlength="10" autocomplete="new-password"></label><button class="btn primary" type="submit" style="margin-top:.8rem">Change password</button></form></div>`);
  bind(el, { pw: async (_f, d) => { await post('/api/auth/password', d); toast('Password changed. Sign in again.', 'ok'); S.user = null; location.hash = '#/login'; } });
}
