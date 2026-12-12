import crypto from 'node:crypto';

export const b64u = {
  enc: (buf) => Buffer.from(buf).toString('base64url'),
  dec: (s) => Buffer.from(s, 'base64url'),
  encJson: (o) => Buffer.from(JSON.stringify(o)).toString('base64url'),
  decJson: (s) => JSON.parse(Buffer.from(s, 'base64url').toString('utf8')),
};

export const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
export const sha256b64u = (data) => b64u.enc(sha256(data));
export const randomToken = (bytes = 24) => crypto.randomBytes(bytes).toString('base64url');
export const uuid = () => crypto.randomUUID();
export const nowSec = () => Math.floor(Date.now() / 1000);
export const iso = (d = new Date()) => new Date(d).toISOString();

export class HttpError extends Error {
  constructor(status, message, code, detail) {
    super(message);
    this.status = status;
    this.code = code || 'error';
    this.detail = detail;
  }
}
export const bad = (m, code, detail) => new HttpError(400, m, code || 'bad_request', detail);
export const unauthorized = (m = 'Sign in required') => new HttpError(401, m, 'unauthorized');
export const forbidden = (m = 'You do not have permission to do this') => new HttpError(403, m, 'forbidden');
export const notFound = (m = 'Not found') => new HttpError(404, m, 'not_found');

// wraps async express handlers
export const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

export function getPath(obj, p) {
  // dotted path with optional [] to fan out arrays: "invoiceRefs[].invoiceNumber"
  const parts = p.split('.');
  let cur = [obj];
  for (const part of parts) {
    const fan = part.endsWith('[]');
    const key = fan ? part.slice(0, -2) : part;
    const next = [];
    for (const c of cur) {
      if (c == null) continue;
      const v = c[key];
      if (v == null) continue;
      if (fan) (Array.isArray(v) ? v : []).forEach((x) => next.push(x));
      else next.push(v);
    }
    cur = next;
  }
  return cur.filter((v) => v != null);
}

export function canonicalSort(o) {
  if (Array.isArray(o)) return o.map(canonicalSort);
  if (o && typeof o === 'object') {
    return Object.keys(o).sort().reduce((a, k) => ((a[k] = canonicalSort(o[k])), a), {});
  }
  return o;
}
export const stableStringify = (o) => JSON.stringify(canonicalSort(o));
