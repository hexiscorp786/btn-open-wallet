import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as slhdsa from '@noble/post-quantum/slh-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_x25519, ml_kem768_p256, ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js';
import { b64u } from './util.js';

// ----------------------------------------------------------------------------
// JOSE toolkit (no external JOSE library): keys, JWS for several algorithms,
// JWK thumbprints (RFC 7638), JWE ECDH-ES + AES-GCM (RFC 7516/7518), and
// JSON Canonicalization (RFC 8785, JCS).
//
//   EdDSA     Ed25519            (default, all BTN signatures)
//   ES256     ECDSA P-256        (HAIP / EU wallets, X.509, mdoc)
//
// Post-quantum signatures (JWK kty "AKP", names as in draft-ietf-cose-dilithium and draft-ietf-cose-sphincs-plus):
//   ML-DSA-44 / 65 / 87          FIPS 204 lattice (65 = BTN default companion signature, 87 = CNSA 2.0 level)
//   SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}   FIPS 205 stateless hash-based, all 12 parameter sets
//   FN-DSA-512 / 1024            Falcon, FIPS 206 is still a draft: EXPERIMENTAL, refused unless enabled with setExperimental()
//
// Post-quantum key encapsulation (JWK kty "AKP", use "enc"; JWE direct key agreement, CEK from Concat KDF over the KEM secret):
//   X-Wing                       ML-KEM-768 + X25519 hybrid (draft-connolly-cfrg-xwing-kem): BTN's default
//   ML-KEM-768-P256, ML-KEM-1024-P384   hybrids with the NIST curves (the TLS groups BSI and CNSA 2.0 point to)
//   ML-KEM-512 / 768 / 1024      FIPS 203 on its own (names as in draft-ietf-jose-pqc-kem). BTN only uses these when an
//                                operator sets PQ_ALLOW_PURE_KEM=true, because Germany and France want hybrid only.
//
// registerAlgorithm() lets an operator plug in an algorithm BTN does not ship (for example a KpqC scheme) without
// touching the core: the rest of BTN (keystore, companion signatures, JWE, DID documents) works on names.
// ----------------------------------------------------------------------------

const PQ_SIG = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
for (const hash of ['sha2', 'shake']) for (const bits of [128, 192, 256]) for (const v of ['s', 'f']) PQ_SIG[`SLH-DSA-${hash.toUpperCase()}-${bits}${v}`] = slhdsa[`slh_dsa_${hash}_${bits}${v}`];
PQ_SIG['FN-DSA-512'] = falcon512; PQ_SIG['FN-DSA-1024'] = falcon1024;
export const EXPERIMENTAL_ALGS = ['FN-DSA-512', 'FN-DSA-1024'];
let experimentalOn = false;
export const setExperimental = (on) => { experimentalOn = !!on; };
const gate = (alg) => { if (EXPERIMENTAL_ALGS.includes(alg) && !experimentalOn) throw new Error(`${alg} is experimental (FIPS 206 is still a draft). Set PQ_EXPERIMENTAL=true to enable it`); };

const KEM = { 'X-Wing': ml_kem768_x25519, 'ML-KEM-768-P256': ml_kem768_p256, 'ML-KEM-1024-P384': ml_kem1024_p384, 'ML-KEM-512': ml_kem512, 'ML-KEM-768': ml_kem768, 'ML-KEM-1024': ml_kem1024 };
export const PURE_KEM_ALGS = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'];
export const KEM_ALGS = Object.keys(KEM);
export const isKem = (alg) => Object.hasOwn(KEM, alg);

export const PQ_ALGS = Object.keys(PQ_SIG);
export const ALGS = ['EdDSA', 'ES256', ...PQ_ALGS];
export const isPq = (alg) => PQ_ALGS.includes(alg) || isKem(alg);
const impl = (alg) => KEM[alg] || PQ_SIG[alg];
const seedLen = (alg) => impl(alg).lengths.seed;

/** Add an algorithm BTN does not ship. kind: 'signature' ({ keygen(seed), sign(msg, sk), verify(sig, msg, pk), lengths: { seed } }) or 'kem' ({ keygen(seed), encapsulate(pk), decapsulate(ct, sk), lengths: { seed } }). */
export function registerAlgorithm(kind, name, implementation) {
  if (!/^[A-Za-z0-9][A-Za-z0-9+._-]{1,39}$/.test(String(name))) throw new Error('Algorithm name must be 2-40 characters: letters, digits and + . _ -');
  if (['EdDSA', 'ES256', 'ECDH-ES'].includes(name) || impl(name)) throw new Error(`${name} is already registered`);
  const need = kind === 'signature' ? ['keygen', 'sign', 'verify'] : kind === 'kem' ? ['keygen', 'encapsulate', 'decapsulate'] : null;
  if (!need) throw new Error("kind must be 'signature' or 'kem'");
  for (const f of need) if (typeof implementation?.[f] !== 'function') throw new Error(`${name}: implementation needs ${f}()`);
  if (!(implementation.lengths?.seed > 0)) throw new Error(`${name}: implementation needs lengths.seed`);
  if (kind === 'signature') { PQ_SIG[name] = implementation; PQ_ALGS.push(name); ALGS.push(name); } else { KEM[name] = implementation; KEM_ALGS.push(name); }
}

// secret keys are derived from the stored seed; cache so a signer does not re-derive on every signature
const skCache = new Map();
const secretKey = (alg, seedB64) => {
  const k = `${alg}:${seedB64}`;
  if (!skCache.has(k)) { if (skCache.size > 200) skCache.clear(); skCache.set(k, impl(alg).keygen(b64u.dec(seedB64)).secretKey); }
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
  if (impl(alg)) {
    gate(alg);
    const seed = crypto.randomBytes(seedLen(alg));
    const k = impl(alg).keygen(seed);
    const pub = { kty: 'AKP', alg, pub: b64u.enc(Buffer.from(k.publicKey)), ...(isKem(alg) ? { use: 'enc' } : {}) };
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
  if (PQ_SIG[alg]) { gate(alg); return Buffer.from(PQ_SIG[alg].sign(msg, secretKey(alg, privateJwk.priv))); }
  throw new Error(`Unsupported algorithm ${alg}`);
}

export function verify(publicJwk, data, sig, alg) {
  try {
    const a = algForJwk(publicJwk);
    if (alg && alg !== a) return false; // the header alg must match the key type
    const msg = Buffer.from(data);
    if (a === 'EdDSA') return crypto.verify(null, msg, crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x }, format: 'jwk' }), sig);
    if (a === 'ES256') return crypto.verify('sha256', msg, { key: crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y }, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, sig);
    if (PQ_SIG[a]) { gate(a); return PQ_SIG[a].verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(b64u.dec(publicJwk.pub))); }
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

// Quantum-safe JWE: direct key agreement with a post-quantum KEM (X-Wing, ML-KEM-768-P256, ML-KEM-1024-P384, or ML-KEM-512/768/1024).
// Header { alg: <KEM name>, enc, ek: <KEM ciphertext> }. The CEK comes from Concat KDF over the KEM shared secret,
// exactly as ECDH-ES does over Z. The names are the draft names (draft-ietf-jose-pqc-kem) or BTN profile names until the RFCs settle.
function jweEncryptKem(payload, recipientJwk, { enc, kid, apu, apv }) {
  const alg = recipientJwk.alg;
  const { cipherText, sharedSecret } = KEM[alg].encapsulate(b64u.dec(recipientJwk.pub));
  const header = { alg, enc, ek: b64u.enc(Buffer.from(cipherText)), ...(kid ? { kid } : {}), ...(apu ? { apu: b64u.enc(Buffer.from(apu)) } : {}), ...(apv ? { apv: b64u.enc(Buffer.from(apv)) } : {}) };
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
  if (recipientJwk.kty === 'AKP' && isKem(recipientJwk.alg)) return jweEncryptKem(payload, recipientJwk, { enc, kid, apu, apv });
  if (recipientJwk.kty !== 'EC' || recipientJwk.crv !== 'P-256') throw new Error('JWE recipient key must be EC P-256 or a post-quantum KEM key');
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
  if (!(header.alg === 'ECDH-ES' || isKem(header.alg)) || !encBits(header.enc)) throw new Error('Unsupported JWE algorithm');
  if (isKem(header.alg) && (recipientPrivateJwk.alg !== header.alg || !header.ek)) throw new Error(`JWE needs the ${header.alg} decryption key`);
  const z = isKem(header.alg) ? Buffer.from(KEM[header.alg].decapsulate(b64u.dec(header.ek), secretKey(header.alg, recipientPrivateJwk.priv))) : crypto.diffieHellman({ privateKey: crypto.createPrivateKey({ key: recipientPrivateJwk, format: 'jwk' }), publicKey: crypto.createPublicKey({ key: header.epk, format: 'jwk' }) });
  const cek = concatKdf(z, header.enc, header.apu ? b64u.dec(header.apu) : Buffer.alloc(0), header.apv ? b64u.dec(header.apv) : Buffer.alloc(0), encBits(header.enc));
  const d = crypto.createDecipheriv(`aes-${encBits(header.enc)}-gcm`, cek, b64u.dec(iv));
  d.setAAD(Buffer.from(p));
  d.setAuthTag(b64u.dec(tag));
  return { header, plaintext: Buffer.concat([d.update(b64u.dec(ct)), d.final()]).toString() };
}
