import { html, modal, toast } from './ui.js';

// Camera QR scanner. Uses the browser's BarcodeDetector when it has one, otherwise the bundled jsQR.
// Resolves with the text in the QR code, or null if the person closes it.
let jsqrLoading = null;
function loadJsQr() {
  if (window.jsQR) return Promise.resolve(window.jsQR);
  jsqrLoading ||= new Promise((ok, fail) => {
    const s = document.createElement('script');
    s.src = '/vendor/jsQR.js';
    s.onload = () => ok(window.jsQR);
    s.onerror = () => fail(new Error('QR reader could not load'));
    document.head.appendChild(s);
  });
  return jsqrLoading;
}

export async function scanQr({ title = 'Scan a QR code' } = {}) {
  if (!navigator.mediaDevices?.getUserMedia) { toast('This browser cannot use the camera. Paste the link instead.', 'bad'); return null; }
  let stream;
  try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false }); } catch (e) {
    toast(`Camera not available: ${e.message}. Paste the link instead.`, 'bad'); return null;
  }
  return new Promise((resolve) => {
    let done = false;
    const stop = (v) => { if (done) return; done = true; stream.getTracks().forEach((t) => t.stop()); m.close(); resolve(v); };
    const m = modal(html`<h2>${title}</h2><p class="small muted">Point the camera at the QR code shown by the issuer, bank or other wallet.</p>
      <video id="scanv" playsinline muted style="width:100%;max-height:60vh;border-radius:10px;background:#000"></video>
      <div class="row" style="margin-top:.8rem"><button class="btn" data-close-btn>Cancel</button></div>`, { onClose: () => stop(null) });
    const video = m.el.querySelector('#scanv');
    video.srcObject = stream;
    video.play().catch(() => {});
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const detector = 'BarcodeDetector' in window ? new window.BarcodeDetector({ formats: ['qr_code'] }) : null;
    const tick = async () => {
      if (done) return;
      try {
        if (video.readyState >= 2) {
          if (detector) {
            const codes = await detector.detect(video);
            if (codes[0]?.rawValue) return stop(codes[0].rawValue);
          } else {
            const jsQR = await loadJsQr();
            canvas.width = video.videoWidth; canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0);
            const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
            if (code?.data) return stop(code.data);
          }
        }
      } catch { /* keep trying */ }
      setTimeout(tick, 250);
    };
    tick();
  });
}

// What is this link? Used by the scanner and the "Open a link" box to send it to the right screen.
export function classifyLink(text) {
  const t = String(text || '').trim();
  if (!t) return { kind: 'empty' };
  if (/^[a-z0-9+.-]+:\/\//i.test(t) && !/^https?:/i.test(t)) {
    if (/[?&](credential_offer|credential_offer_uri)=/.test(t)) return { kind: 'offer', value: t };
    if (/[?&](request_uri|request|client_id|dcql_query)=/.test(t)) return { kind: 'request', value: t };
  }
  if (/[#&?]offer=/.test(t) || /\/offers\/[^/?]+\?c=/.test(t) || /\/wallet\/credential_offer\?/.test(t)) return { kind: 'offer', value: t };
  if (/\/wallet\/authorize\?/.test(t) || /\/requests\/[^/]+\/object/.test(t) || /#\/present\?request_uri=/.test(t)) return { kind: 'request', value: t };
  if (/#\/proof\/[^?]+\?k=/.test(t)) return { kind: 'proof', value: t };
  if (t.startsWith('eyJ') || t.startsWith('{') || /^[A-Za-z0-9_-]{60,}$/.test(t)) return { kind: 'credential', value: t };
  return { kind: 'unknown', value: t };
}

// Unwrap our own web links to the value inside (#/receive?offer=…, #/present?request_uri=…, /wallet/…?…)
export function unwrap(kind, t) {
  try {
    const u = new URL(t);
    const hq = new URLSearchParams(u.hash.split('?')[1] || '');
    if (kind === 'offer') {
      if (hq.get('offer')) return hq.get('offer');
      if (u.pathname.endsWith('/wallet/credential_offer')) return `openid-credential-offer://?${u.searchParams.toString()}`;
    }
    if (kind === 'request') {
      if (hq.get('request_uri')) return hq.get('request_uri');
      if (u.pathname.endsWith('/wallet/authorize')) return `openid4vp://?${u.searchParams.toString()}`;
    }
  } catch { /* not a URL */ }
  return t;
}

export function routeLink(text) {
  const c = classifyLink(text);
  if (c.kind === 'offer') { location.hash = `#/receive?offer=${encodeURIComponent(unwrap('offer', c.value))}`; return true; }
  if (c.kind === 'request') { location.hash = `#/present?request_uri=${encodeURIComponent(unwrap('request', c.value))}`; return true; }
  if (c.kind === 'proof') { location.hash = c.value.slice(c.value.indexOf('#')); return true; }
  if (c.kind === 'credential') { location.hash = `#/receive?credential=${encodeURIComponent(c.value)}`; return true; }
  toast('This QR code is not a credential offer, a request or a proof link', 'bad');
  return false;
}
