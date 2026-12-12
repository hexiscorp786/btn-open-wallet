import { get, post, del } from '../api.js';
import { html, mount, bind, toast, copy, modal, pill, checksList, fmtDate, fmtTime, title } from '../ui.js';
import { wallet, typeLabel } from '../state.js';

const wp = () => `/api/wallets/${wallet().id}`;
const val = (v) => (v && typeof v === 'object' ? JSON.stringify(v) : String(v));
const STATUS = { pending: 'Waiting for an answer', received: 'Answered', rejected: 'Answer did not pass checks', cancelled: 'Cancelled', expired: 'Expired' };
const statusPill = (s) => html`<span class="pill ${s === 'received' ? 'valid' : s === 'rejected' ? 'revoked' : s === 'pending' ? 'brand' : ''}">${STATUS[s] || title(s)}</span>`;

export async function qrImg(text) {
  const r = await get(`/api/qr?text=${encodeURIComponent(text)}`);
  return html`<img class="qr" alt="QR code" width="200" height="200" src="${r.dataUrl}">`;
}

// ------------------------------------------------------------------ list + builder
export async function exchange(el) {
  const [{ requests }, { types }, info] = await Promise.all([get(`${wp()}/exchange/requests`), get('/api/credential-types'), get(wp())]);
  const canAsk = ['owner', 'signer'].includes(info.role);
  mount(el, html`
    <div class="page-head"><div><h1>Ask another wallet</h1><p class="muted">Ask another entity's wallet to share details with you. They see who is asking and why, and choose what to share. Only what they approve comes back, and you keep it for a limited time.</p></div></div>
    ${canAsk ? html`<div class="card"><h2>New request</h2>
      <form data-form="create">
        <label>Why are you asking? <span class="hint">The other person sees this.</span><input name="purpose" required maxlength="300" placeholder="e.g. Confirm your IEC before we sign the supply contract"></label>
        <p class="small"><b>What do you want to see?</b> Tick a credential, then the details you need.</p>
        <div class="grid g2">${types.filter((t) => t.holder_kind !== 'signer' || true).map((t) => {
          const props = Object.keys(t.subject_schema?.properties || {}).filter((k) => k !== 'id');
          return html`<div class="card" style="margin:0"><label class="check"><input type="checkbox" name="type_${t.type}" data-type="${t.type}"><span><b>${t.display_name}</b></span></label>
            <div class="small" style="margin-top:.4rem">${props.map((p) => html`<label class="check lite"><input type="checkbox" data-pick="${t.type}" data-claim="${p}">${title(p)}</label>`)}</div></div>`; })}</div>
        <div class="grid g2" style="margin-top:.8rem"><label>Keep what they share for <span class="hint">(days)</span><input type="number" name="retentionDays" min="1" max="365" value="30"></label>
          <label>Request valid for <span class="hint">(minutes)</span><input type="number" name="expiresMinutes" min="5" max="10080" value="60"></label></div>
        <div class="row" style="margin-top:1rem"><button class="btn primary" type="submit">Create request</button></div>
      </form><div id="created"></div></div>` : html`<div class="banner info">Only owners and signers can ask other wallets.</div>`}
    <div class="card scroll"><h2>Your requests</h2>${requests.length ? html`<table><tr><th>Purpose</th><th>Asking for</th><th>Status</th><th>Created</th><th></th></tr>
      ${requests.map((r) => html`<tr><td><b>${r.purpose}</b></td><td class="small">${r.types.map(typeLabel).join(', ')}</td><td>${statusPill(r.status)}</td><td class="small">${fmtTime(r.createdAt)}</td><td><a class="btn small" href="#/exchange/${r.id}">Open</a></td></tr>`)}</table>`
      : html`<div class="empty">You have not asked anyone yet.</div>`}</div>
    <details class="card"><summary>How this works</summary>
      <p class="small">Your wallet signs the request with its own DID, so the other wallet knows it is really you. The other person reviews it and shares only the details they choose. Your wallet checks the issuer's signature, that nothing was changed, and that the credential is still valid, and then shows you the result. It is the same open OpenID4VP flow that banks use, so any wallet that speaks it can answer.</p></details>`);

  bind(el, {
    create: async (f, d) => {
      const credentials = [];
      f.querySelectorAll('[data-type]:checked').forEach((cb, i) => {
        const t = cb.dataset.type;
        const claims = [...f.querySelectorAll(`[data-pick="${t}"]:checked`)].map((x) => ({ name: x.dataset.claim }));
        credentials.push({ id: `q${i + 1}`, type: t, claims });
      });
      if (!credentials.length) throw new Error('Tick at least one credential to ask for');
      if (credentials.some((c) => !c.claims.length)) throw new Error('Tick at least one detail for each credential you chose');
      const r = await post(`${wp()}/exchange/requests`, { purpose: d.purpose, query: { credentials }, retentionDays: Number(d.retentionDays), expiresMinutes: Number(d.expiresMinutes) });
      toast('Request created', 'ok');
      const qr = await qrImg(r.walletLink);
      mount(el.querySelector('#created'), html`<div class="banner ok" style="margin-top:1rem"><b>Send this to the other wallet.</b> It works until ${fmtTime(r.expiresAt)}.
        <div class="row" style="margin-top:.6rem;align-items:flex-start;gap:1rem">${qr}<div class="sp">
          <label>Link for a person (opens their wallet here)<div class="codebox">${r.walletLink}</div></label>
          <div class="row" style="margin:.4rem 0"><button class="btn small" data-act="cp" data-v="${r.walletLink}">Copy link</button><button class="btn small" data-act="cp" data-v="${r.requestUri}">Copy request address</button><button class="btn small" data-act="cp" data-v="${r.deepLink}">Copy wallet-app link</button></div>
          <p class="tiny muted">Request address: for another OpenID4VP wallet. Wallet-app link: opens an app that handles <span class="mono">openid4vp://</span>.</p>
          <a class="btn primary" href="#/exchange/${r.id}">Watch for the answer</a></div></div></div>`);
    },
    cp: async (t) => copy(t.dataset.v),
  });
}

// ------------------------------------------------------------------ one request
export async function exchangeDetail(el, ctx) {
  const id = ctx.params[0];
  const { request: r } = await get(`${wp()}/exchange/requests/${id}`);
  const res = r.result;
  const qr = r.status === 'pending' && r.walletLink ? await qrImg(r.walletLink) : '';
  mount(el, html`
    <p class="small"><a href="#/exchange">← Ask another wallet</a></p>
    <div class="page-head"><div><div class="row">${statusPill(r.status)}</div><h1 style="margin-top:.4rem">${r.purpose}</h1>
      <p class="muted">Asked ${fmtTime(r.createdAt)} · asking for ${r.types.map(typeLabel).join(', ')}</p></div>
      <div class="row">${r.status === 'pending' ? html`<button class="btn" data-act="reload">Check for an answer</button>` : ''}
        <button class="btn danger" data-act="close">${r.status === 'pending' ? 'Cancel request' : 'Delete details'}</button></div></div>
    ${r.status === 'pending' ? html`<div class="card"><h2>Waiting for the other wallet</h2><div class="row" style="align-items:flex-start;gap:1rem">${qr}<div class="sp">
      <p class="small">Send them this link or QR code. It is valid until ${fmtTime(r.expiresAt)}.</p>
      <div class="codebox">${r.walletLink}</div><div class="row" style="margin-top:.5rem"><button class="btn small" data-act="cp" data-v="${r.walletLink}">Copy link</button><button class="btn small" data-act="cp" data-v="${r.requestUri}">Copy request address</button></div></div></div></div>` : ''}
    ${r.status === 'expired' ? html`<div class="banner warn">This request ran out of time without an answer. Create a new one.</div>` : ''}
    ${r.status === 'rejected' ? html`<div class="banner bad"><b>An answer arrived, but it did not pass the checks.</b> Nothing from it is shown as trusted. See the reasons below.</div>` : ''}
    ${r.status === 'received' ? html`<div class="banner ok"><b>Answered${r.fromWallet ? ` by ${r.fromWallet}` : ''}.</b> Every credential was checked: issuer signature, that nothing was changed, validity and status, and that it was made for this request. Kept until ${fmtDate(new Date(new Date(r.answeredAt).getTime() + r.retentionDays * 86400000))}, then deleted automatically.</div>` : ''}
    ${res ? html`${Object.entries(res.credentials || {}).map(([qid, c]) => {
        const q = (r.query.credentials || []).find((x) => x.id === qid);
        return html`<div class="card"><div class="row"><h2 class="sp">${typeLabel(c.type || q?.type)}</h2>${!c.presented ? html`<span class="pill">Not shared</span>` : c.ok ? html`<span class="pill valid">Checks passed</span>` : html`<span class="pill revoked">Checks failed</span>`}</div>
          ${!c.presented ? html`<p class="small muted">They chose not to share this${c.required ? ' (it was required, so the request is incomplete)' : ''}.</p>` : ''}
          <table class="kv">${Object.entries(c.shared || {}).map(([k, v]) => html`<tr><td>${title(k)}</td><td>${val(v)}</td></tr>`)}</table>
          ${c.issuer ? html`<p class="tiny muted">Issued by ${c.issuerName || ''} <span class="mono">${c.issuer}</span><br>Made for: <span class="mono">${c.boundTo}</span></p>` : ''}
          ${c.checks?.length ? html`<details ${c.ok ? '' : 'open'}><summary>What was checked</summary>${checksList(c.checks)}</details>` : ''}</div>`; })}
      ` : ''}`);
  bind(el, {
    reload: async () => exchangeDetail(el, ctx),
    cp: async (t) => copy(t.dataset.v),
    close: async () => {
      if (!confirm(r.status === 'pending' ? 'Cancel this request?' : 'Delete the details you received? This cannot be undone.')) return;
      await del(`${wp()}/exchange/requests/${id}`); toast('Done', 'ok'); location.hash = '#/exchange';
    },
  });
}

// ------------------------------------------------------------------ move a credential (modal, used from credential detail)
export function moveModal(credentialId, onDone) {
  const m = modal(html`<h2>Move to another wallet</h2>
    <p class="small muted">A credential is tied to the key of the wallet that holds it, so it cannot be copied. Instead, the issuer issues a fresh copy to the new wallet. When the new wallet collects it, this one is revoked, so only one copy stays valid.</p>
    <form id="mv"><label>New wallet identifier <span class="hint">(optional, a did:web address; only that wallet can collect it)</span><input name="newHolder" placeholder="did:web:other-wallet.example:wallets:…"></label>
    <div class="row end" style="margin-top:.8rem"><button class="btn" type="button" data-close-btn>Cancel</button><button class="btn primary" type="submit">Ask the issuer</button></div></form><div id="mvr"></div>`);
  m.el.querySelector('#mv').onsubmit = async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector('button[type=submit]'); btn.disabled = true;
    try {
      const newHolder = e.target.newHolder.value.trim();
      const r = await post(`${wp()}/credentials/${credentialId}/move`, newHolder ? { newHolder } : {});
      const qr = await qrImg(r.offerUri);
      mount(m.el.querySelector('#mvr'), html`<div class="banner ok" style="margin-top:1rem"><b>The issuer agreed.</b> Give this offer to the receiving wallet. It works once, until ${fmtTime(r.expiresAt)}${r.newHolder ? `, and only for ${r.newHolder}` : ''}.
        <div class="row" style="margin-top:.6rem;align-items:flex-start;gap:1rem">${qr}<div class="sp"><div class="codebox">${r.offerUri}</div>
        <div class="row" style="margin-top:.4rem"><button class="btn small" data-act="cpo">Copy offer link</button></div></div></div></div>`);
      m.el.querySelector('[data-act=cpo]').onclick = () => copy(r.offerUri);
      e.target.hidden = true;
      onDone && onDone();
    } catch (err) { toast(err.message, 'bad'); btn.disabled = false; }
  };
}
