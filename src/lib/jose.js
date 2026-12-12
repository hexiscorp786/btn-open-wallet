import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { b64u } from './util.js';

// ----------------------------------------------------------------------------
// JOSE toolkit (no external JOSE library): keys, JWS for several algorithms,
// JWK thumbprints (RFC 7638), JWE ECDH-ES + AES-GCM (RFC 7516/7518), and
// JSON Canonicalization (RFC 8785, JCS).
//
//   EdDSA     Ed25519            (default, all BTN signatures)
//   ES256     ECDSA P-256        (HAIP / EU wallets, X.509, mdoc)
//   ML-DSA-44 FIPS 204 lattice   (post-quantum, Data Integrity hybrid proofs; JWK kty "AKP")
//   ML-DSA-65 FIPS 204 lattice   (post-quantum, NIST category 3: BTN companion signatures, anchors, webhooks)
//   ML-DSA-87 FIPS 204 lattice   (post-quantum, category 5, CNSA 2.0 level; optional)
//   SLH-DSA-SHA2-128s FIPS 205   (stateless hash-based, conservative backup: registry checkpoints)
//   X-Wing    ML-KEM-768 (FIPS 203) + X25519 hybrid KEM (draft-connolly-cfrg-xwing-kem): quantum-safe encryption
// ----------------------------------------------------------------------------

const PQ_SIG = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87, 'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s };
const SEED_LEN = { 'ML-DSA-44': 32, 'ML-DSA-65': 32, 'ML-DSA-87': 32, 'SLH-DSA-SHA2-128s': 48, 'X-Wing': 32 };
export const PQ_ALGS = Object.keys(PQ_SIG);
export const ALGS = ['EdDSA', 'ES256', ...PQ_ALGS];
export const isPq = (alg) => PQ_ALGS.includes(alg) || alg === 'X-Wing';
// secret keys are derived from the stored seed; cache so a signer does not re-derive on every signature
const skCache = new Map();
const secretKey = (alg, seedB64) => {
  const k = `${alg}:${seedB64}`;
  if (!skCache.has(k)) { if (skCache.size > 200) skCache.clear(); skCache.set(k, (alg === 'X-Wing' ? ml_kem768_x25519 : PQ_SIG[alg]).keygen(b64u.dec(seedB64)).secretKey); }
  return skCache.get(k);
};

export function algForJwk(jwk) {
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') return 'EdDSA';
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') return 'ES256';
  if (jwk.kty === 'AKP' && PQ_SIG[jwk.alg]) return jwk.alg;
  throw new Error(`Unsupported key type ${jwk.kty}/${jwk.crv || jwk.alg}`);
}

export function generateKey(alg = 'EdDSA') {
  if (alg === 'EdDSA') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    return { publicJwk: publicKey.export({ format: 'jwk' }), privateJwk: privateKey.export({ format: 'jwk' }) };
  }
  if (alg === 'ES256') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return { publicJwk: publicKey.export({ format: 'jwk' }), privateJwk: privateKey.export({ format: 'jwk' }) };
  }
  if (PQ_SIG[alg] || alg === 'X-Wing') {
    const seed = crypto.randomBytes(SEED_LEN[alg]);
    const k = (alg === 'X-Wing' ? ml_kem768_x25519 : PQ_SIG[alg]).keygen(seed);
    const pub = { kty: 'AKP', alg, pub: b64u.enc(Buffer.from(k.publicKey)), ...(alg === 'X-Wing' ? { use: 'enc' } : {}) };
    return { publicJwk: pub, privateJwk: { ...pub, priv: b64u.enc(seed) } };
  }
  throw new Error(`Unsupported algorithm ${alg}`);
}

export const publicOnly = (jwk) => {
  const { d, priv, ...rest } = jwk; // eslint-disable-line no-unused-vars
  return rest;
};

export function sign(privateJwk, data, alg = algForJwk(privateJwk)) {
  const msg = Buffer.from(data);
  if (alg === 'EdDSA') return crypto.sign(null, msg, crypto.createPrivateKey({ key: privateJwk, format: 'jwk' }));
  if (alg === 'ES256') return crypto.sign('sha256', msg, { key: crypto.createPrivateKey({ key: privateJwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' });
  if (PQ_SIG[alg]) return Buffer.from(PQ_SIG[alg].sign(msg, secretKey(alg, privateJwk.priv)));
  throw new Error(`Unsupported algorithm ${alg}`);
}

export function verify(publicJwk, data, sig, alg) {
  try {
    const a = algForJwk(publicJwk);
    if (alg && alg !== a) return false; // the header alg must match the key type
    const msg = Buffer.from(data);
    if (a === 'EdDSA') return crypto.verify(null, msg, crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x }, format: 'jwk' }), sig);
    if (a === 'ES256') return crypto.verify('sha256', msg, { key: crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y }, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, sig);
    if (PQ_SIG[a]) return PQ_SIG[a].verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(b64u.dec(publicJwk.pub)));
  } catch { /* fall through */ }
  return false;
}

export function signJws(header, payload, privateJwk) {
  const h = { alg: algForJwk(privateJwk), ...header };
  const input = `${b64u.encJson(h)}.${b64u.encJson(payload)}`;
  return `${input}.${b64u.enc(sign(privateJwk, input, h.alg))}`;
}

// RFC 7638 JWK thumbprint (required members only, lexicographic order)
export function thumbprint(jwk) {
  const req = { EC: ['crv', 'kty', 'x', 'y'], OKP: ['crv', 'kty', 'x'], RSA: ['e', 'kty', 'n'], AKP: ['alg', 'kty', 'pub'] }[jwk.kty];
  if (!req) throw new Error('Unsupported JWK for thumbprint');
  const o = {};
  for (const k of req) o[k] = jwk[k];
  return b64u.enc(crypto.createHash('sha256').update(JSON.stringify(o)).digest());
}

// ---------------------------------------------------------------- JCS (RFC 8785)
export function canonicalize(v) {
  if (v === null || typeof v !== 'object') {
    if (typeof v === 'number' && !Number.isFinite(v)) throw new Error('JCS: non-finite number');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map((x) => canonicalize(x === undefined ? null : x)).join(',')}]`;
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(v[k])}`).join(',')}}`;
}

// ---------------------------------------------------------------- JWE: ECDH-ES (direct) + A128GCM / A256GCM
function concatKdf(z, enc, apu, apv, bits) {
  const len = (b) => { const x = Buffer.alloc(4); x.writeUInt32BE(b.length); return Buffer.concat([x, b]); };
  const round = Buffer.from([0, 0, 0, 1]);
  const supp = Buffer.alloc(4); supp.writeUInt32BE(bits);
  const other = Buffer.concat([len(Buffer.from(enc)), len(apu), len(apv), supp]);
  return crypto.createHash('sha256').update(Buffer.concat([round, z, other])).digest().subarray(0, bits / 8);
}
const encBits = (enc) => ({ A128GCM: 128, A256GCM: 256 }[enc]);

// Quantum-safe JWE: direct key agreement with the X-Wing hybrid KEM (ML-KEM-768 + X25519).
// Header { alg: "X-Wing", enc, ek: <KEM ciphertext> }. The CEK comes from Concat KDF over the KEM shared secret,
// exactly as ECDH-ES does over Z. "X-Wing" is the BTN profile name until IETF JOSE registers a PQ KEM algorithm.
function jweEncryptKem(payload, recipientJwk, { enc, kid, apu, apv }) {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(b64u.dec(recipientJwk.pub));
  const header = { alg: 'X-Wing', enc, ek: b64u.enc(Buffer.from(cipherText)), ...(kid ? { kid } : {}), ...(apu ? { apu: b64u.enc(Buffer.from(apu)) } : {}), ...(apv ? { apv: b64u.enc(Buffer.from(apv)) } : {}) };
  return seal(header, concatKdf(Buffer.from(sharedSecret), enc, Buffer.from(apu), Buffer.from(apv), encBits(enc)), payload);
}
function seal(header, cek, payload) {
  const iv = crypto.randomBytes(12);
  const protectedB64 = b64u.encJson(header);
  const cipher = crypto.createCipheriv(`aes-${encBits(header.enc)}-gcm`, cek, iv);
  cipher.setAAD(Buffer.from(protectedB64));
  const ct = Buffer.concat([cipher.update(typeof payload === 'string' ? payload : JSON.stringify(payload)), cipher.final()]);
  return `${protectedB64}..${b64u.enc(iv)}.${b64u.enc(ct)}.${b64u.enc(cipher.getAuthTag())}`;
}

export function jweEncrypt(payload, recipientJwk, { enc = 'A128GCM', kid, apu = '', apv = '' } = {}) {
  if (!encBits(enc)) throw new Error(`Unsupported enc ${enc}`);
  if (recipientJwk.kty === 'AKP' && recipientJwk.alg === 'X-Wing') return jweEncryptKem(payload, recipientJwk, { enc, kid, apu, apv });
  if (recipientJwk.kty !== 'EC' || recipientJwk.crv !== 'P-256') throw new Error('JWE recipient key must be EC P-256 or X-Wing');
  if (!encBits(enc)) throw new Error(`Unsupported enc ${enc}`);
  const eph = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const z = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey({ key: publicOnly(recipientJwk), format: 'jwk' }) });
  const epk = eph.publicKey.export({ format: 'jwk' });
  const header = { alg: 'ECDH-ES', enc, epk: { kty: 'EC', crv: 'P-256', x: epk.x, y: epk.y }, ...(kid ? { kid } : {}), ...(apu ? { apu: b64u.enc(Buffer.from(apu)) } : {}), ...(apv ? { apv: b64u.enc(Buffer.from(apv)) } : {}) };
  const cek = concatKdf(z, enc, Buffer.from(apu), Buffer.from(apv), encBits(enc));
  const iv = crypto.randomBytes(12);
  const protectedB64 = b64u.encJson(header);
  const cipher = crypto.createCipheriv(`aes-${encBits(enc)}-gcm`, cek, iv);
  cipher.setAAD(Buffer.from(protectedB64));
  const ct = Buffer.concat([cipher.update(typeof payload === 'string' ? payload : JSON.stringify(payload)), cipher.final()]);
  return `${protectedB64}..${b64u.enc(iv)}.${b64u.enc(ct)}.${b64u.enc(cipher.getAuthTag())}`;
}

export function jweDecrypt(jwe, recipientPrivateJwk) {
  const [p, ek, iv, ct, tag] = String(jwe).split('.');
  if (tag === undefined || ek !== '') throw new Error('Not a compact ECDH-ES JWE');
  const header = b64u.decJson(p);
  if (!['ECDH-ES', 'X-Wing'].includes(header.alg) || !encBits(header.enc)) throw new Error('Unsupported JWE algorithm');
  if (header.alg === 'X-Wing' && (recipientPrivateJwk.alg !== 'X-Wing' || !header.ek)) throw new Error('JWE needs the X-Wing decryption key');
  const z = header.alg === 'X-Wing' ? Buffer.from(ml_kem768_x25519.decapsulate(b64u.dec(header.ek), secretKey('X-Wing', recipientPrivateJwk.priv))) : crypto.diffieHellman({ privateKey: crypto.createPrivateKey({ key: recipientPrivateJwk, format: 'jwk' }), publicKey: crypto.createPublicKey({ key: header.epk, format: 'jwk' }) });
  const cek = concatKdf(z, header.enc, header.apu ? b64u.dec(header.apu) : Buffer.alloc(0), header.apv ? b64u.dec(header.apv) : Buffer.alloc(0), encBits(header.enc));
  const d = crypto.createDecipheriv(`aes-${encBits(header.enc)}-gcm`, cek, b64u.dec(iv));
  d.setAAD(Buffer.from(p));
  d.setAuthTag(b64u.dec(tag));
  return { header, plaintext: Buffer.concat([d.update(b64u.dec(ct)), d.final()]).toString() };
}
