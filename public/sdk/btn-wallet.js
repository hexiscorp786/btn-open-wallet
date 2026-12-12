/*!
 * BTN Open Wallet: web SDK for websites and web apps (no dependencies, about 6 KB).
 *
 * Lets any website ask for credentials (OpenID4VP 1.0) or hand out a credential (OpenID4VCI 1.0)
 * in the way that suits the person's device:
 *   1. a browser or phone wallet, through the W3C Digital Credentials API, when the browser has one
 *   2. a wallet app on the same device (openid4vp:// or openid-credential-offer:// link)
 *   3. BTN Open Wallet on the web (https link, same device)
 *   4. any wallet on another device: a QR code
 *
 * It does not create requests or offers: your server does that (with any OpenID4VP verifier or OpenID4VCI issuer,
 * including the BTN test kits), then gives the links to this page.
 *
 *   <script src="https://YOUR-WALLET/sdk/btn-wallet.js"></script>
 *   <div id="share"></div>
 *   <script>
 *     BTNWallet.requestPresentation({
 *       container: '#share',
 *       request: 'openid4vp://?client_id=...&request_uri=...',     // from your verifier
 *       dcApiRequest: { protocol: 'openid4vp-v1-signed', data: { request: '<signed request JWT>' } }, // optional
 *       onDigitalCredential: (data) => fetch('/my-verifier/dc-api', { method: 'POST', body: JSON.stringify(data) }),
 *       pollUrl: '/my-verifier/status/123',  // optional: GET returns JSON; done when status is not "pending"
 *       onDone: (result) => console.log(result),
 *     });
 *   </script>
 *
 * Pop-up mode (BTN web wallet on the same device): the wallet opens in a pop-up and reports the outcome back with
 * postMessage ({ type: 'btn:presentation' | 'btn:credential', status }), checked against the wallet's origin.
 *
 * Web components, no code needed:
 *   <btn-wallet-request request="openid4vp://…" poll-url="/status/123"></btn-wallet-request>
 *   <btn-wallet-offer offer="openid-credential-offer://…"></btn-wallet-offer>
 *   element.addEventListener('btn-result', (e) => console.log(e.detail));
 *
 * Server side (apps and AI agents): /api/agent/* with a scoped token. See docs/PLUGINS.md.
 *
 * Your page's Content-Security-Policy must allow img-src from the wallet origin (for the QR image).
 */
(function (global) {
  'use strict';
  var script = document.currentScript;
  var cfg = { walletUrl: script ? new URL(script.src).origin : location.origin, labels: {} };
  var L = function (k, d) { return cfg.labels[k] || d; };

  function el(tag, attrs, children) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { if (k === 'style') e.style.cssText = attrs[k]; else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), attrs[k]); else e.setAttribute(k, attrs[k]); });
    (children || []).forEach(function (c) { e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }
  function target(c) { var t = typeof c === 'string' ? document.querySelector(c) : c; if (!t) throw new Error('BTNWallet: container not found'); return t; }
  function query(link) { var i = String(link).indexOf('?'); return i < 0 ? '' : String(link).slice(i + 1); }
  // accepts an openid4vp:// link, an https request_uri, or { client_id, request_uri }
  function vpLink(r) {
    if (typeof r === 'object') return 'openid4vp://?client_id=' + encodeURIComponent(r.client_id) + '&request_uri=' + encodeURIComponent(r.request_uri) + (r.request_uri_method ? '&request_uri_method=' + r.request_uri_method : '');
    if (/^https?:\/\//.test(r) && !/[?&]request_uri=/.test(r)) return 'openid4vp://?request_uri=' + encodeURIComponent(r);
    return r;
  }
  function offerLink(o) {
    if (typeof o === 'object') return 'openid-credential-offer://?credential_offer=' + encodeURIComponent(JSON.stringify(o));
    if (/^https?:\/\//.test(o) && !/[?&]credential_offer(_uri)?=/.test(o)) return 'openid-credential-offer://?credential_offer_uri=' + encodeURIComponent(o);
    return o;
  }
  var mobile = function () { return /Android|iPhone|iPad|iPod/i.test(navigator.userAgent); };
  var hasDcApi = function () { return typeof global.DigitalCredential !== 'undefined' && navigator.credentials && navigator.credentials.get; };

  function poll(url, onDone, every) {
    var stop = false;
    (function tick() {
      if (stop) return;
      fetch(url, { credentials: 'include' }).then(function (r) { return r.json(); }).then(function (j) {
        if (j && j.status && j.status !== 'pending') { stop = true; onDone && onDone(j); } else setTimeout(tick, every || 2000);
      }).catch(function () { setTimeout(tick, (every || 2000) * 2); });
    })();
    return function () { stop = true; };
  }

  function widget(container, title, appLink, webLink, opts) {
    var box = target(container);
    box.innerHTML = '';
    var btn = 'display:inline-block;margin:.25rem .4rem .25rem 0;padding:.55rem .9rem;border-radius:8px;border:1px solid #1f4fd1;font:600 14px system-ui;text-decoration:none;cursor:pointer;';
    var wrap = el('div', { class: 'btnw', style: 'font:14px system-ui;color:#1b2333;border:1px solid #dde3ee;border-radius:12px;padding:1rem;max-width:360px;background:#fff' }, [
      el('div', { style: 'font-weight:700;margin-bottom:.4rem' }, [title]),
    ]);
    if (opts.dc) wrap.appendChild(el('button', { type: 'button', style: btn + 'background:#1f4fd1;color:#fff', onclick: opts.dc }, [L('dc', 'Use a wallet on this device')]));
    wrap.appendChild(el('a', { href: appLink, style: btn + 'background:' + (opts.dc ? '#fff;color:#1f4fd1' : '#1f4fd1;color:#fff') }, [L('app', 'Open in my wallet app')]));
    wrap.appendChild(el('a', { href: webLink, target: '_blank', rel: 'noopener', style: btn + 'background:#fff;color:#1f4fd1', onclick: function (e) {
      if (opts.popup === false) return;
      e.preventDefault();
      BTNWallet.openPopup(webLink, function (m) { status.textContent = m.status === 'shared' || m.status === 'received' ? L('done', 'Done.') : m.status; opts.onPopupResult && opts.onPopupResult(m); });
    } }, [L('web', 'Open in BTN Open Wallet')]));
    if (!mobile() || opts.alwaysQr) {
      wrap.appendChild(el('div', { style: 'margin-top:.6rem;font-size:12px;color:#5b6475' }, [L('qr', 'Or scan with any wallet on your phone:')]));
      wrap.appendChild(el('img', { alt: 'QR code', width: '220', height: '220', style: 'display:block;margin-top:.3rem', src: cfg.walletUrl + '/qr.svg?text=' + encodeURIComponent(appLink) }));
    }
    var status = el('div', { style: 'margin-top:.5rem;font-size:12px;color:#5b6475' }, []);
    wrap.appendChild(status);
    box.appendChild(wrap);
    return { box: wrap, status: function (t) { status.textContent = t; } };
  }

  var BTNWallet = {
    version: '1.1.0',
    configure: function (o) { Object.keys(o || {}).forEach(function (k) { cfg[k] = o[k]; }); return cfg; },
    /** Links for a verifier request, for every kind of wallet. */
    presentationLinks: function (request) {
      var link = vpLink(request); var q = query(link);
      return { openid4vp: link, haip: 'haip-vp://?' + q, eudi: 'eudi-openid4vp://?' + q, btnWebWallet: cfg.walletUrl + '/wallet/authorize?' + q };
    },
    offerLinks: function (offer) {
      var link = offerLink(offer); var q = query(link);
      return { openid: link, haip: 'haip-vci://?' + q, btnWebWallet: cfg.walletUrl + '/wallet/credential_offer?' + q };
    },
    hasDigitalCredentialsApi: hasDcApi,
    /** Open a BTN web-wallet link in a pop-up; onResult gets the wallet's postMessage (origin-checked). */
    openPopup: function (link, onResult) {
      var u = new URL(link);
      u.searchParams.set('btn_origin', location.origin);
      var w = global.open(u.toString(), 'btn-wallet', 'popup=yes,width=520,height=760');
      if (!w) { location.href = link; return null; } // pop-ups blocked: same tab
      function on(ev) {
        if (ev.origin !== new URL(cfg.walletUrl).origin || !ev.data || ev.data.source !== 'btn-open-wallet') return;
        global.removeEventListener('message', on);
        onResult && onResult(ev.data);
      }
      global.addEventListener('message', on);
      return w;
    },
    /** Ask for credentials. Returns { stop } (stops polling). */
    requestPresentation: function (o) {
      var links = BTNWallet.presentationLinks(o.request);
      var dc = o.dcApiRequest && hasDcApi() ? function () {
        ui.status(L('waiting', 'Waiting for your wallet…'));
        navigator.credentials.get({ mediation: 'required', digital: { requests: [].concat(o.dcApiRequest) } })
          .then(function (c) { ui.status(L('sent', 'Sent. Checking…')); return o.onDigitalCredential && o.onDigitalCredential(c.data || c, c.protocol); })
          .catch(function (e) { ui.status(e.message); });
      } : null;
      var ui = widget(o.container, o.title || L('askTitle', 'Share your credentials'), links.openid4vp, links.btnWebWallet, { dc: dc, alwaysQr: o.alwaysQr, popup: o.popup, onPopupResult: function (m) { o.onPopupResult && o.onPopupResult(m); if (!o.pollUrl && o.onDone) o.onDone(m); } });
      var stop = o.pollUrl ? poll(o.pollUrl, function (r) { ui.status(L('done', 'Done.')); o.onDone && o.onDone(r); }, o.pollEvery) : function () {};
      return { links: links, stop: stop };
    },
    /** Hand out a credential offer. */
    offerCredential: function (o) {
      var links = BTNWallet.offerLinks(o.offer);
      var ui = widget(o.container, o.title || L('offerTitle', 'Add this credential to your wallet'), links.openid, links.btnWebWallet, { alwaysQr: o.alwaysQr, popup: o.popup, onPopupResult: function (m) { if (!o.pollUrl && o.onDone) o.onDone(m); } });
      if (o.txCode) ui.status(L('pin', 'Your wallet will ask for the PIN you were sent separately.'));
      var stop = o.pollUrl ? poll(o.pollUrl, function (r) { ui.status(L('done', 'Done.')); o.onDone && o.onDone(r); }, o.pollEvery) : function () {};
      return { links: links, stop: stop };
    },
    /** Check any credential with the wallet server's W3C VC API (no account needed). */
    verify: function (credential, options) {
      return fetch(cfg.walletUrl + '/vc-api/credentials/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ verifiableCredential: credential, options: options || {} }) }).then(function (r) { return r.json(); });
    },
  };
  global.BTNWallet = BTNWallet;

  // ---- web components (custom elements): drop-in plugins for any page or framework
  if (global.customElements && global.HTMLElement) {
    var fire = function (elx, detail) { elx.dispatchEvent(new CustomEvent('btn-result', { detail: detail, bubbles: true })); };
    var defineEl = function (name, kind) {
      if (customElements.get(name)) return;
      customElements.define(name, class extends HTMLElement {
        connectedCallback() {
          var self = this; var box = document.createElement('div'); this.appendChild(box);
          var common = { container: box, title: this.getAttribute('title') || undefined, pollUrl: this.getAttribute('poll-url') || undefined, alwaysQr: this.hasAttribute('always-qr'),
            onDone: function (r) { fire(self, r); } };
          this._ctl = kind === 'request' ? BTNWallet.requestPresentation(Object.assign(common, { request: this.getAttribute('request') }))
            : BTNWallet.offerCredential(Object.assign(common, { offer: this.getAttribute('offer') }));
        }
        disconnectedCallback() { this._ctl && this._ctl.stop && this._ctl.stop(); }
      });
    };
    defineEl('btn-wallet-request', 'request');
    defineEl('btn-wallet-offer', 'offer');
  }
})(typeof window !== 'undefined' ? window : this);
