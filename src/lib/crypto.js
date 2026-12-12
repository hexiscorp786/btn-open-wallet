import crypto from 'node:crypto';
import { config } from '../config.js';
import { b64u } from './util.js';
import { verify as joseVerify, ALGS } from './jose.js';

// ---------- Ed25519 keys & JWS ----------
export function generateEd25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { publicJwk: publicKey.export({ format: 'jwk' }), privateJwk: privateKey.export({ format: 'jwk' }) };
}
const pubKeyObj = (jwk) => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
const privKeyObj = (jwk) => crypto.createPrivateKey({ key: jwk, format: 'jwk' });

export const signBytes = (privateJwk, data) => crypto.sign(null, Buffer.from(data), privKeyObj(privateJwk));
export function verifyBytes(publicJwk, data, sig) {
  try {
    return crypto.verify(null, Buffer.from(data), pubKeyObj(publicJwk), sig);
  } catch {
    return false;
  }
}

export function signJwt(header, payload, privateJwk) {
  const h = { alg: 'EdDSA', ...header };
  const input = `${b64u.encJson(h)}.${b64u.encJson(payload)}`;
  return `${input}.${b64u.enc(signBytes(privateJwk, input))}`;
}
export function parseJwt(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('Not a JWT');
  try {
    return { header: b64u.decJson(parts[0]), payload: b64u.decJson(parts[1]), signature: b64u.dec(parts[2]), input: `${parts[0]}.${parts[1]}` };
  } catch {
    throw new Error('JWT is not valid base64url JSON');
  }
}
// Any supported algorithm (EdDSA, ES256, ML-DSA-44); the header alg must match the key type.
export const verifyJwtSignature = (parsed, publicJwk) => ALGS.includes(parsed.header.alg) && joseVerify(publicJwk, parsed.input, parsed.signature, parsed.header.alg);

// HS256 for our own short-lived session tokens
export function signSession(payload) {
  const input = `${b64u.encJson({ alg: 'HS256', typ: 'JWT' })}.${b64u.encJson(payload)}`;
  return `${input}.${b64u.enc(crypto.createHmac('sha256', config.sessionKey).update(input).digest())}`;
}
export function verifySession(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const expect = crypto.createHmac('sha256', config.sessionKey).update(`${parts[0]}.${parts[1]}`).digest();
  const got = b64u.dec(parts[2]);
  if (got.length !== expect.length || !crypto.timingSafeEqual(got, expect)) return null;
  try {
    const p = b64u.decJson(parts[1]);
    if (!p.exp || p.exp < Math.floor(Date.now() / 1000)) return null;
    return p;
  } catch {
    return null;
  }
}

// ---------- encryption at rest (AES-256-GCM) ----------
export function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', config.encKey, iv);
  const ct = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return `v1.${b64u.enc(iv)}.${b64u.enc(c.getAuthTag())}.${b64u.enc(ct)}`;
}
export function decrypt(blob) {
  const [v, iv, tag, ct] = String(blob).split('.');
  if (v !== 'v1') throw new Error('Unknown ciphertext version');
  const d = crypto.createDecipheriv('aes-256-gcm', config.encKey, b64u.dec(iv));
  d.setAuthTag(b64u.dec(tag));
  return Buffer.concat([d.update(b64u.dec(ct)), d.final()]).toString('utf8');
}

// ---------- passwords ----------
export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const N = 16384;
  const h = crypto.scryptSync(pw, salt, 64, { N, r: 8, p: 1 });
  return `scrypt$${N}$${b64u.enc(salt)}$${b64u.enc(h)}`;
}
export function checkPassword(pw, stored) {
  const [alg, N, salt, hash] = String(stored).split('$');
  if (alg !== 'scrypt') return false;
  const h = crypto.scryptSync(pw, b64u.dec(salt), 64, { N: Number(N), r: 8, p: 1 });
  const want = b64u.dec(hash);
  return h.length === want.length && crypto.timingSafeEqual(h, want);
}
