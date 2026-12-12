export class ApiError extends Error {
  constructor(status, body) { super(body?.error?.message || `Request failed (${status})`); this.status = status; this.code = body?.error?.code; this.detail = body?.error?.detail; }
}
// "Confirm it is you" (step-up): the server answers 428 with the reasons; the person confirms with a passkey or
// their password, and the original request is sent again. Registered by main.js (avoids an import cycle with ui.js).
let stepUpHandler = null;
export const onStepUp = (fn) => { stepUpHandler = fn; };

export async function api(method, url, body, retried = false) {
  const r = await fetch(url, { method, credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-requested-with': 'BTNOpenWallet' }, body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = await r.json(); } catch { /* empty */ }
  if (!r.ok) {
    if (r.status === 401 && !url.startsWith('/api/auth/')) { location.hash = '#/login'; }
    if (r.status === 428 && json?.error?.code === 'step_up_required' && stepUpHandler && !retried) {
      const ok = await stepUpHandler(json.error.detail || {});
      if (ok) return api(method, url, body, true);
    }
    throw new ApiError(r.status, json);
  }
  return json;
}
export const get = (u) => api('GET', u);
export const post = (u, b) => api('POST', u, b ?? {});
export const del = (u) => api('DELETE', u);
export const patch = (u, b) => api('PATCH', u, b);
