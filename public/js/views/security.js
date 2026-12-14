import { get, post, del, api } from '../api.js';
import { html, mount, bind, modal, toast, copy, icon } from '../ui.js';
import { S, wallet } from '../state.js';
import { createPasskey, usePasskey, passkeysSupported } from '../webauthn.js';

// ---------------------------------------------------------------- "confirm it is you" (step-up)
export function stepUpPrompt(detail) {
  const methods = detail.methods || ['password'];
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; m.close(); resolve(v); };
    const m = modal(html`<h2>Confirm it is you</h2>
      <p class="small">This needs a quick confirmation, so that a script, an AI agent or someone who got hold of your password cannot do it alone.</p>
      <ul class="small">${(detail.reasons || []).map((r) => html`<li>${r}</li>`)}</ul>
      ${methods.includes('passkey') ? html`<button class="btn primary" data-k="pk">Use my passkey</button>`
        : html`<form id="su"><label>Your password<input type="password" name="pw" required autocomplete="current-password"></label>
          <div class="row"><button class="btn primary" type="submit">Confirm</button>${passkeysSupported() ? html`<a href="#/security" class="small" data-close-btn>Set up a passkey instead</a>` : ''}</div></form>`}
      <div class="row end" style="margin-top:.6rem"><button class="btn" data-close-btn>Cancel</button></div>`, { onClose: () => finish(false) });
    const pk = m.el.querySelector('[data-k=pk]');
    if (pk) pk.onclick = async () => {
      try { const o = await post('/api/auth/step-up/options'); await post('/api/auth/step-up', { response: await usePasskey(o) }); finish(true); } catch (e) { toast(e.message, 'bad'); }
    };
    const f = m.el.querySelector('#su');
    if (f) f.onsubmit = async (e) => {
      e.preventDefault();
      try { await post('/api/auth/step-up', { password: f.pw.value }); finish(true); } catch (err) { toast(err.message, 'bad'); }
    };
  });
}

const LEVEL = { safe: ['valid', 'Quantum-safe'], protected: ['valid', 'Protected (hybrid)'], 'low-risk': ['warn', 'Low risk'], exposed: ['revoked', 'Exposed'] };

export async function security(el) {
  const me = await get('/api/auth/security');
  const admin = S.user?.role === 'admin';
  const sec = admin ? await get('/api/admin/security') : null;
  const std = admin ? await get('/api/admin/security/standards') : null;
  mount(el, html`<div class="page-head"><div><h1>Security</h1><p class="muted">Passkeys, protection against AI-agent and phishing attacks, and readiness for quantum computers.</p></div></div>
    <div class="grid g2">
      <div class="card"><h2>My passkeys</h2>
        <p class="small muted">A passkey (your phone, laptop fingerprint or a security key) signs you in without a password and confirms sensitive actions. It only works on this site, so look-alike sites and bots cannot use it. Once you have one, sensitive actions need the passkey, not the password.</p>
        ${me.passkeys.length ? html`<table>${me.passkeys.map((k) => html`<tr><td><b>${k.name}</b><div class="tiny muted">added ${new Date(k.created_at).toLocaleDateString()}${k.last_used_at ? ` · used ${new Date(k.last_used_at).toLocaleString()}` : ''}</div></td><td class="right"><button class="btn small danger" data-act="rm" data-id="${k.id}">Remove</button></td></tr>`)}</table>` : html`<div class="banner warn small">No passkey yet. Add one: it is the strongest protection for this wallet.</div>`}
        <form data-form="addpk" class="row" style="margin-top:.6rem"><input name="name" placeholder="Name, e.g. My phone" value="My device" style="flex:1"><button class="btn primary" type="submit" ${passkeysSupported() ? '' : 'disabled'}>Add a passkey</button></form>
        <p class="tiny muted">Last confirmation: ${me.stepUp.at ? `${new Date(me.stepUp.at).toLocaleString()} (${me.stepUp.method})` : 'none'} · confirmations last ${me.minutes} minutes · mode: ${me.mode}</p></div>
      <div class="card"><h2>What protects you</h2><ul class="checks small">
        <li>${icon(true)}<div><b>Text from banks and issuers is treated as data</b><div class="muted">Hidden characters are removed and phrases that try to steer an AI agent (“ignore previous instructions”, “approve automatically”) are flagged before you answer.</div></div></li>
        <li>${icon(true)}<div><b>Look-alike detection</b><div class="muted">Names that copy a bank you used before, mixed alphabets and punycode addresses are flagged.</div></div></li>
        <li>${icon(true)}<div><b>Risky shares need a confirmation</b><div class="muted">Standing permissions, onward sharing, data leaving India, first contact with an unproven verifier, or a burst of shares.</div></div></li>
        <li>${icon(true)}<div><b>Apps and AI agents cannot share alone</b><div class="muted">They get their own limited token; every answer they prepare waits for a person.</div></div></li>
        <li>${icon(true)}<div><b>Quantum-safe signatures and encryption</b><div class="muted">ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signatures, ML-KEM (FIPS 203) encryption in hybrid with X25519 or P-256/P-384, and hybrid TLS key exchange. Settings follow national guidance (see Standards coverage, admins).</div></div></li></ul></div>
    </div>
    ${sec ? html`<div class="card"><h2>Quantum readiness <span class="pill ${sec.readiness.score >= 80 ? 'valid' : 'warn'}">${sec.readiness.score}%</span></h2>
      <p class="small muted">Policy: <b>${sec.readiness.policy}</b> · profile: <b>${sec.readiness.profile}</b> · post-quantum signature: <b>${sec.readiness.pqSignature}</b> · checkpoint backup: <b>${sec.readiness.pqBackupSignature}</b> · TLS groups: <span class="mono tiny">${sec.readiness.tlsGroups || 'classical only'}</span></p>
      <table><tr><th>Area</th><th>Status</th><th>How</th><th>Next</th></tr>${sec.readiness.rows.map((r) => html`<tr><td><b>${r.area}</b><div class="tiny muted">${r.algs.join(' · ')}</div></td><td><span class="pill ${LEVEL[r.level][0]}">${LEVEL[r.level][1]}</span></td><td class="small">${r.how}</td><td class="small muted">${r.next || '—'}</td></tr>`)}</table>
      <div class="row" style="margin-top:.8rem"><button class="btn" data-act="cbom">Download crypto inventory (CBOM)</button><button class="btn" data-act="cp">Sign a registry checkpoint now</button><button class="btn" data-act="vcp">Check the latest checkpoint</button></div>
      <div id="cpout">${sec.checkpoint ? html`<p class="tiny muted">Latest checkpoint: ${sec.checkpoint.statement.eventCount} events, ${new Date(sec.checkpoint.statement.createdAt).toLocaleString()}</p>` : ''}</div></div>` : ''}
    ${std ? html`<div class="card"><h2>Standards coverage <span class="pill ${std.profile.ok ? 'valid' : 'warn'}">profile: ${std.profile.active}</span></h2>
      <p class="small muted">${std.counts.implemented} algorithms work now, ${std.counts.experimental} are experimental (off by default), ${std.counts.notImplemented} are not implemented (reason shown). Set <span class="mono">PQ_PROFILE=high</span> for level-5 bodies (NSA CNSA 2.0, Australia ASD, India's roadmap).</p>
      ${std.profile.items.filter((i) => !i.ok).length ? html`<div class="banner warn small">${std.profile.items.filter((i) => !i.ok).map((i) => html`<div>${i.text}</div>`)}</div>` : ''}
      <table><tr><th>Country or body</th><th>Status</th><th>Key dates</th><th>What is missing</th></tr>${std.jurisdictions.map((j) => html`<tr><td><b>${j.name}</b><div class="tiny muted">${j.instrument}</div></td><td><span class="pill ${j.status === 'full' || j.status === 'covered' ? 'valid' : 'warn'}">${j.status}</span></td><td class="tiny">${j.dates.map((d) => html`<div>${d.on.slice(0, 4)}: ${d.what}</div>`)}</td><td class="tiny">${[...j.checks.filter((c) => !c.ok).map((c) => c.text), ...j.gaps.map((g) => `${g.id}: ${g.why}`), ...j.caveats].map((t) => html`<div>${t}</div>`)}</td></tr>`)}</table>
      <details style="margin-top:.6rem"><summary class="small">All algorithms (${std.algorithms.length})</summary><table class="tiny"><tr><th>Name</th><th>Standard</th><th>Status</th></tr>${std.algorithms.map((a) => html`<tr><td class="mono">${a.id}</td><td>${a.standard}</td><td>${a.impl === 'no' ? html`<span class="pill warn">not implemented</span> ${a.why}` : a.impl === 'experimental' ? html`<span class="pill warn">experimental</span> ${a.enabled ? 'on' : 'off'}` : html`<span class="pill valid">works</span>`}</td></tr>`)}</table></details></div>` : ''}`);
  bind(el, {
    addpk: async (_f, d) => {
      const o = await post('/api/auth/passkeys/options');
      const response = await createPasskey(o);
      await post('/api/auth/passkeys', { response, name: d.name });
      toast('Passkey added', 'ok'); security(el);
    },
    rm: async (t) => { if (!confirm('Remove this passkey?')) return; await del(`/api/auth/passkeys/${t.dataset.id}`); toast('Removed', 'ok'); security(el); },
    cbom: async () => {
      const bom = await get('/api/admin/security/cbom');
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(bom, null, 2)], { type: 'application/json' })); a.download = 'btn-open-wallet.cbom.json'; a.click();
    },
    cp: async () => { await post('/api/admin/registry/checkpoint'); toast(`Checkpoint signed with ${sec.readiness.pqSignature} and ${sec.readiness.pqBackupSignature}`, 'ok'); security(el); },
    vcp: async () => {
      const r = await get('/api/admin/registry/checkpoint/verify');
      mount(el.querySelector('#cpout'), r.checks ? html`<ul class="checks small" style="margin-top:.6rem">${Object.entries(r.checks).map(([k, c]) => html`<li>${icon(c.ok)}<div><b>${k}</b><div class="muted">${c.detail}</div></div></li>`)}</ul>` : html`<p class="small muted">${r.detail}</p>`);
    },
  });
}

// ---------------------------------------------------------------- connected apps and AI agents
export async function apps(el) {
  const w = wallet();
  const owner = w.role === 'owner';
  // owners manage apps; signers see (and decide) what apps prepared for them
  const d = owner ? await get(`/api/wallets/${w.id}/apps`) : { apps: [], scopes: {}, deliveries: [], approvals: (await get(`/api/wallets/${w.id}/approvals`)).approvals };
  const pending = d.approvals.filter((a) => a.status === 'pending');
  mount(el, html`<div class="page-head"><div><h1>Apps and AI agents</h1><p class="muted">Connect a web app (bank portal, ERP, marketplace) or an AI assistant to this wallet. They get a limited token: they can read and prepare, never share on their own.</p></div></div>
    ${pending.length ? html`<div class="card" style="border-color:#e8b100"><h2>Waiting for you (${pending.length})</h2>${pending.map((a) => html`<div class="card" style="margin:.5rem 0">
      <div><b>${a.appName}</b> <span class="pill">${a.appKind === 'agent' ? 'AI agent' : 'web app'}</span> prepared an answer</div>
      <p class="small">${a.summary}</p><p class="tiny muted">The summary uses text written by the verifier. Check it, then confirm with your passkey or password.</p>
      <div class="row"><a class="btn" href="#/present?request_uri=${encodeURIComponent(a.request?.request || '')}">Review in full</a><button class="btn primary" data-act="ok" data-id="${a.id}">Approve and share</button><button class="btn danger" data-act="no" data-id="${a.id}">Reject</button></div></div>`)}</div>` : ''}
    ${!owner && !pending.length ? html`<div class="card"><p class="muted">Nothing is waiting for you. Only owners connect apps; you approve what they prepare.</p></div>` : ''}
    ${owner ? html`<div class="grid g2">
      <div class="card"><h2>Connected</h2>${d.apps.length ? html`<table>${d.apps.map((a) => html`<tr><td><b>${a.name}</b> <span class="pill ${a.status === 'active' ? 'valid' : ''}">${a.status}</span><div class="tiny muted">${a.kind === 'agent' ? 'AI agent' : 'Web app'} · ${a.scopes.join(', ')}${a.origins.length ? ` · ${a.origins.join(', ')}` : ''} · ${a.ratePerMin}/min${a.lastUsedAt ? ` · last used ${new Date(a.lastUsedAt).toLocaleString()}` : ''}</div></td>
        <td class="right">${a.status === 'active' ? html`<button class="btn small danger" data-act="rev" data-id="${a.id}">Disconnect</button>` : ''}</td></tr>`)}</table>` : html`<p class="muted small">Nothing connected yet.</p>`}
        ${d.approvals.filter((a) => a.status !== 'pending').length ? html`<h3 style="margin-top:1rem">Recent decisions</h3><table class="small">${d.approvals.filter((a) => a.status !== 'pending').slice(0, 8).map((a) => html`<tr><td>${a.appName}</td><td>${a.summary}</td><td><span class="pill">${a.status}</span></td></tr>`)}</table>` : ''}</div>
      <div class="card"><h2>Connect an app or agent</h2>
        <form data-form="mk">
          <div class="grid g2"><label>Name<input name="name" required placeholder="e.g. Finance assistant"></label>
          <label>Kind<select name="kind"><option value="web_app">Web app</option><option value="agent">AI agent</option></select></label></div>
          <fieldset><legend class="small">It may</legend>${Object.entries(d.scopes).map(([k, v]) => html`<label class="check lite"><input type="checkbox" name="sc_${k}" ${k === 'credentials:read' ? 'checked' : ''}>${v}</label>`)}</fieldset>
          <label>Allowed website origins <span class="hint">(for browser apps, one per line, e.g. https://erp.example)</span><textarea name="origins" style="min-height:50px"></textarea></label>
          <label>Webhook address <span class="hint">(optional, https: receives the wallet's signed events)</span><input name="webhook" placeholder="https://erp.example/btn-webhook"></label>
          <div class="grid g2"><label>Calls per minute<input type="number" name="rate" value="30" min="1" max="600"></label><label>Valid for (days)<input type="number" name="days" value="90" min="1" max="365"></label></div>
          <button class="btn primary" type="submit">Connect</button></form>
        <p class="tiny muted">API: <span class="mono">/api/agent/…</span> with <span class="mono">Authorization: Bearer btnapp_…</span>. See docs/PLUGINS.md.</p></div>
    </div>` : ''}
    ${d.deliveries.length ? html`<div class="card"><h2>Webhook deliveries</h2><table class="small">${d.deliveries.map((x) => html`<tr><td>${x.event}</td><td><span class="pill ${x.status === 'delivered' ? 'valid' : 'warn'}">${x.status}</span></td><td class="tiny muted">${new Date(x.created_at).toLocaleString()} ${x.last_error || ''}</td></tr>`)}</table></div>` : ''}`);
  bind(el, {
    mk: async (f, dd) => {
      const scopes = Object.keys(d.scopes).filter((k) => f[`sc_${k}`]?.checked);
      const r = await post(`/api/wallets/${w.id}/apps`, { name: dd.name, kind: dd.kind, scopes, origins: (dd.origins || '').split(/\s+/).filter(Boolean), webhookUrl: dd.webhook || null, ratePerMin: Number(dd.rate), days: Number(dd.days) });
      const m = modal(html`<h2>Connected: ${r.app.name}</h2><p class="small">Copy this token into the app now. It is shown only once and works only for this wallet.</p><div class="codebox">${r.token}</div>
        <div class="row end" style="margin-top:.8rem"><button class="btn" data-k="cp">Copy</button><button class="btn primary" data-close-btn>Done</button></div>`, { onClose: () => apps(el) });
      m.el.querySelector('[data-k=cp]').onclick = () => copy(r.token);
    },
    rev: async (t) => { if (!confirm('Disconnect this app? Its token stops working at once.')) return; await post(`/api/wallets/${w.id}/apps/${t.dataset.id}/revoke`); toast('Disconnected', 'ok'); apps(el); },
    ok: async (t) => { const r = await post(`/api/wallets/${w.id}/approvals/${t.dataset.id}`, { decision: 'approve' }); toast(r.result?.verifier?.accepted ? 'Shared and accepted' : 'Shared', 'ok'); apps(el); },
    no: async (t) => { await post(`/api/wallets/${w.id}/approvals/${t.dataset.id}`, { decision: 'reject' }); toast('Rejected. Nothing was shared.', 'ok'); apps(el); },
  });
}
export { api };
