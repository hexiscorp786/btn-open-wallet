import { api, post } from '../api.js';
import { html, mount, bind, toast, raw } from '../ui.js';
import { S } from '../state.js';
import { passkeysSupported, usePasskey } from '../webauthn.js';

export const authView = (mode) => async (app) => {
  const login = mode === 'login';
  const demo = S.config.demo;
  mount(app, html`<div class="auth"><div class="box">
    <div class="brand"><svg width="30" height="30" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0f2747"/><path d="M9 14h14v9H9z" fill="#fff"/><path d="M12 14v-3a4 4 0 018 0v3" fill="none" stroke="#fff" stroke-width="2"/></svg> BTN Open Wallet</div>
    <h1>${login ? 'Sign in' : 'Create your entity wallet'}</h1>
    <p class="muted">${login ? 'Hold, share and verify your trade credentials.' : 'One wallet per exporter. You become its owner and can add signers later.'}</p>
    ${demo && login ? html`<div class="banner info small"><b>Rehearsal mode is on.</b> Demo accounts exist: <span class="mono">exporter@demo.example</span> (owner) and <span class="mono">signer@demo.example</span> (signer). The password is the <span class="mono">DEMO_PASSWORD</span> setting (see the README).</div>` : ''}
    <form data-form="${mode}">
      ${login ? '' : html`<label>Your name<input name="name" required minlength="2" autocomplete="name"></label>
        <label>Entity (exporter) name<input name="entityName" required minlength="2" placeholder="e.g. Jagannath Fabrics Pvt Ltd"></label>
        <label>IEC <span class="hint">(10 characters, optional now)</span><input name="iec" maxlength="10" style="text-transform:uppercase" placeholder="e.g. 0388012345"></label>`}
      <label>Email<input type="email" name="email" required autocomplete="username"></label>
      <label>Password ${login ? '' : html`<span class="hint">(at least 10 characters, with letters and numbers)</span>`}<input type="password" name="password" required minlength="${login ? 1 : 10}" autocomplete="${login ? 'current-password' : 'new-password'}"></label>
      <div class="row" style="margin-top:1rem"><button class="btn primary" type="submit">${login ? 'Sign in' : 'Create wallet'}</button>
      ${S.config.signup || !login ? html`<a href="${login ? '#/register' : '#/login'}" class="small">${login ? 'Create a wallet' : 'I already have an account'}</a>` : ''}<a href="#/check" class="small">Check a credential or proof (no account)</a></div>
    </form>
    ${login && passkeysSupported() ? html`<div class="row" style="margin-top:.8rem"><button class="btn" data-act="pk">Sign in with a passkey</button><span class="tiny muted">No password; works only on this site.</span></div>` : ''}</div></div>`);
  bind(app, {
    login: async (_f, d) => { await post('/api/auth/login', { email: d.email, password: d.password }); const { afterLogin } = await import('../main.js'); await afterLogin(); },
    pk: async () => {
      const o = await post('/api/auth/passkey-login/options');
      await post('/api/auth/passkey-login', { response: await usePasskey(o) });
      const { afterLogin } = await import('../main.js'); await afterLogin();
    },
    register: async (_f, d) => { await post('/api/auth/register', d); const { afterLogin } = await import('../main.js'); await afterLogin(); toast('Wallet created', 'ok'); },
  });
};
