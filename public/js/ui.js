// Tiny rendering helpers. Everything interpolated is HTML-escaped unless it came from html``.
const RAW = Symbol('raw');
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const render = (v) => (v == null || v === false ? '' : Array.isArray(v) ? v.map(render).join('') : v && v[RAW] ? v.s : esc(v));
export const raw = (s) => ({ [RAW]: true, s: String(s) });
export function html(strings, ...vals) {
  let out = strings[0];
  vals.forEach((v, i) => { out += render(v) + strings[i + 1]; });
  return raw(out);
}
export const mount = (el, tpl) => { el.innerHTML = tpl && tpl[RAW] ? tpl.s : esc(tpl || ''); };

export const fmtDate = (d) => (d ? new Date(d).toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' }) : '—');
export const fmtTime = (d) => (d ? new Date(d).toLocaleString('en-IN', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—');
export const short = (s, n = 18) => (s && s.length > n + 3 ? `${s.slice(0, n)}…${s.slice(-6)}` : s || '');
export const money = (v, c) => `${c || ''} ${Number(v).toLocaleString('en-IN', { maximumFractionDigits: 2 })}`.trim();
const ACR = /\b(iec|gstin|irn|dsa|inr|hs|fob|egm|leo|irm|did|dia|vc|id)\b/gi;
export const title = (s) => String(s || '').replace(/_/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, (c) => c.toUpperCase()).replace(ACR, (m) => m.toUpperCase());

export const STATUS_TEXT = { valid: 'Valid', expired: 'Expired', revoked: 'Revoked', suspended: 'Suspended', superseded: 'Replaced', untrusted: 'Issuer not trusted', invalid: 'Invalid' };
export const pill = (s, text) => html`<span class="pill ${s}">${text || STATUS_TEXT[s] || title(s)}</span>`;
export const icon = (ok, warn) => html`<span class="ic ${warn ? 'warn' : ok ? 'ok' : 'bad'}">${warn ? '!' : ok ? '✓' : '✕'}</span>`;
export const checksList = (checks) => html`<ul class="checks">${(checks || []).map((c) => html`<li>${icon(c.ok, c.warn)}<div><b>${c.label}</b><div class="muted small">${c.detail}</div></div></li>`)}</ul>`;

export function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => el.remove(), kind === 'bad' ? 7000 : 3500);
}

export function modal(content, { onClose } = {}) {
  const root = document.getElementById('modal-root');
  root.innerHTML = `<div class="overlay" data-close><div class="modal" role="dialog" aria-modal="true"></div></div>`;
  const m = root.querySelector('.modal');
  m.innerHTML = content.s;
  const close = () => { root.innerHTML = ''; onClose && onClose(); };
  root.querySelector('.overlay').addEventListener('mousedown', (e) => { if (e.target.dataset.close !== undefined) close(); });
  m.querySelectorAll('[data-close-btn]').forEach((b) => b.addEventListener('click', close));
  return { el: m, close };
}

export async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); } catch { toast('Copy failed; select the text and copy it by hand', 'bad'); }
}

// event delegation for data-act="name" and data-form="name"
export function bind(root, actions) {
  root.onclick = async (e) => {
    const t = e.target.closest('[data-act]');
    if (!t || !root.contains(t)) return;
    const fn = actions[t.dataset.act];
    if (!fn) return;
    e.preventDefault();
    try { await fn(t, e); } catch (err) { toast(err.message || String(err), 'bad'); }
  };
  root.onsubmit = async (e) => {
    const f = e.target.closest('[data-form]');
    if (!f) return;
    e.preventDefault();
    const fn = actions[f.dataset.form];
    if (!fn) return;
    const btn = f.querySelector('button[type=submit]');
    if (btn) btn.disabled = true;
    try { await fn(f, Object.fromEntries(new FormData(f).entries())); } catch (err) { toast(err.message || String(err), 'bad'); } finally { if (btn) btn.disabled = false; }
  };
}
