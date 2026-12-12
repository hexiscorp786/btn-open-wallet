import { get, post, onStepUp } from './api.js';
import { html, mount, bind, toast, raw } from './ui.js';
import { S, wallet, setWallet } from './state.js';
import { authView } from './views/auth.js';
import * as W from './views/wallet.js';
import * as X from './views/exchange.js';
import * as B from './views/btn.js';
import * as I from './views/issuer.js';
import * as V from './views/verifier.js';
import * as A from './views/admin.js';
import { interop } from './views/interop.js';
import * as SEC from './views/security.js';
import * as BIZ from './views/business.js';

const app = document.getElementById('app');

const LOGO = raw(`<svg width="28" height="28" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#fff"/><path d="M9 14h14v9H9z" fill="#0f2747"/><path d="M12 14v-3a4 4 0 018 0v3" fill="none" stroke="#0f2747" stroke-width="2"/></svg>`);

const routes = [
  [/^#\/proof\/([^?]+)/, { public: true, view: B.proofPublic }],
  [/^#\/check$/, { public: true, view: B.checkPublic }],
  [/^#\/login$/, { auth: false, view: authView('login') }],
  [/^#\/register$/, { auth: false, view: authView('register') }],
  [/^#\/?$|^#\/wallet$/, { nav: 'home', view: W.home }],
  [/^#\/credentials\/([^?]+)/, { nav: 'creds', view: W.credentialDetail }],
  [/^#\/credentials/, { nav: 'creds', view: W.credentialsList }],
  [/^#\/receive/, { nav: 'receive', view: W.receive }],
  [/^#\/present/, { nav: 'present', view: W.present }],
  [/^#\/exchange\/([^?]+)/, { nav: 'exchange', view: X.exchangeDetail }],
  [/^#\/exchange/, { nav: 'exchange', view: X.exchange }],
  [/^#\/proofs/, { nav: 'proofs', view: B.proofs }],
  [/^#\/events/, { nav: 'events', view: B.events }],
  [/^#\/btn-registry/, { nav: 'registry', view: B.registry }],
  [/^#\/protocols/, { nav: 'protocols', view: B.protocols }],
  [/^#\/interop/, { nav: 'interop', view: interop }],
  [/^#\/security/, { nav: 'security', view: SEC.security }],
  [/^#\/apps/, { nav: 'apps', view: SEC.apps }],
  [/^#\/business/, { nav: 'business', view: BIZ.business }],
  [/^#\/documents/, { nav: 'documents', view: BIZ.documents }],
  [/^#\/consents/, { nav: 'consents', view: W.consents }],
  [/^#\/activity/, { nav: 'activity', view: W.activity }],
  [/^#\/team/, { nav: 'team', view: W.team }],
  [/^#\/account/, { nav: 'account', view: W.account }],
  [/^#\/issuer/, { nav: 'issuer', admin: true, view: I.issuerConsole }],
  [/^#\/verifier/, { nav: 'verifier', admin: true, view: V.verifierConsole }],
  [/^#\/admin\/trust/, { nav: 'trust', view: A.trust }],
  [/^#\/admin\/types/, { nav: 'types', view: A.types }],
  [/^#\/admin\/system/, { nav: 'system', admin: true, view: A.system }],
];

function nav(key, href, label, extra = '') {
  return html`<a href="${href}" class="${S.nav === key ? 'on' : ''}">${label}${extra}</a>`;
}

async function shell(content) {
  const w = wallet();
  let unread = 0; let info = null;
  if (w) { try { info = await get(`/api/wallets/${w.id}`); unread = info.unread; } catch { /* ignore */ } }
  const admin = S.user.role === 'admin';
  mount(app, html`<div class="shell">
    <aside class="side">
      <div class="brand">${LOGO} BTN Open Wallet</div>
      ${w ? html`<h4>My wallet</h4>
        ${nav('home', '#/', 'Home', unread ? html`<span class="badge">${unread}</span>` : '')}
        ${nav('creds', '#/credentials', 'Credentials')}
        ${nav('receive', '#/receive', 'Receive a credential')}
        ${nav('present', '#/present', 'Requests to share')}
        ${nav('proofs', '#/proofs', 'Create a proof')}
        ${nav('exchange', '#/exchange', 'Ask another wallet')}
        ${nav('business', '#/business', 'Business network')}
        ${nav('documents', '#/documents', 'Documents')}
        ${nav('consents', '#/consents', 'Permissions given')}
        ${nav('events', '#/events', 'BTN events')}
        ${nav('activity', '#/activity', 'Activity log')}
        ${nav('team', '#/team', 'Team and signers')}
        ${nav('apps', '#/apps', 'Apps and AI agents')}` : ''}
      ${(admin && (S.config.issuerKit || S.config.verifierKit)) ? html`<h4>Test kit</h4>
        ${S.config.issuerKit ? nav('issuer', '#/issuer', 'Issuer console') : ''}
        ${S.config.verifierKit ? nav('verifier', '#/verifier', 'Bank / verifier console') : ''}` : ''}
      <h4>Trust</h4>
      ${nav('trust', '#/admin/trust', 'Trust registry')}
      ${nav('types', '#/admin/types', 'Credential types')}
      ${nav('registry', '#/btn-registry', 'BTN registry')}
      ${nav('protocols', '#/protocols', 'Open protocols')}
      ${nav('interop', '#/interop', 'Interop lab')}
      ${nav('security', '#/security', 'Security')}
      <a href="#/check" target="_blank" rel="noopener">Check any credential</a>
      ${admin ? html`${nav('system', '#/admin/system', 'System and audit')}` : ''}
    </aside>
    <div class="main">
      <div class="top">
        <div class="who">
          ${S.wallets.length > 1 ? html`<select id="wsel" style="width:auto">${S.wallets.map((x) => html`<option value="${x.id}" ${x.id === (w && w.id) ? 'selected' : ''}>${x.name}</option>`)}</select>`
            : w ? html`<b>${w.name}</b>` : html`<b>Platform administration</b>`}
          ${w ? html`<span class="chip">${w.iec ? `IEC ${w.iec}` : 'No IEC set'}</span><span class="chip">${w.role}</span>` : ''}
        </div>
        <div class="row"><a href="#/account" class="small">${S.user.name}</a><button class="btn small" data-act="logout">Sign out</button></div>
      </div>
      <div class="content" id="content"></div>
    </div>
  </div>`);
  const sel = document.getElementById('wsel');
  if (sel) sel.onchange = () => { setWallet(sel.value); route(); };
  bind(app, { logout: async () => { await post('/api/auth/logout'); S.user = null; S.wallets = []; location.hash = '#/login'; } });
  return document.getElementById('content');
}

let routing = 0;
async function route() {
  const token = ++routing;
  const h = location.hash || '#/';
  const hit = routes.find(([re]) => re.test(h));
  if (!hit) { location.hash = '#/'; return; }
  const [re, def] = hit;
  if (def.public) { const m = h.match(re) || []; return def.view(app, { params: m.slice(1).map(decodeURIComponent), query: new URLSearchParams(h.split('?')[1] || '') }); }
  if (def.auth === false) { if (S.user) { location.hash = '#/'; return; } return def.view(app); }
  if (!S.user) { try { if (location.hash && location.hash !== '#/') sessionStorage.setItem('el_after', location.hash); } catch { /* storage off */ } location.hash = '#/login'; return; }
  if (def.admin && S.user.role !== 'admin') { location.hash = '#/'; return; }
  S.nav = def.nav;
  if (!wallet() && ['home', 'creds', 'receive', 'present', 'proofs', 'events', 'exchange', 'consents', 'activity', 'team'].includes(def.nav)) {
    if (S.user.role === 'admin') { location.hash = '#/admin/system'; return; }
  }
  const content = await shell();
  if (token !== routing) return;
  const m = h.match(re) || [];
  const q = new URLSearchParams(h.split('?')[1] || '');
  try { await def.view(content, { params: m.slice(1).map(decodeURIComponent), query: q, refresh: route }); }
  catch (e) { mount(content, html`<div class="banner bad"><b>Could not load this page.</b><br>${e.message}</div>`); }
}

onStepUp(SEC.stepUpPrompt);
async function boot() {
  try {
    const me = await get('/api/auth/me');
    S.user = me.user; S.config = me.config; S.wallets = me.wallets || [];
  } catch (e) { mount(app, html`<p class="boot">Cannot reach the server. ${e.message}</p>`); return; }
  window.addEventListener('hashchange', route);
  route();
}
export async function afterLogin() {
  const me = await get('/api/auth/me');
  S.user = me.user; S.config = me.config; S.wallets = me.wallets || [];
  let next = '#/';
  try { next = sessionStorage.getItem('el_after') || '#/'; sessionStorage.removeItem('el_after'); } catch { /* storage off */ }
  location.hash = /^#\/(present|receive)\?/.test(next) ? next : '#/'; // only resume the two link flows
}
boot();
