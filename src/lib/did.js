import crypto from 'node:crypto';
import { config } from '../config.js';
import { getJson } from './safefetch.js';

const cache = new Map(); // did -> {doc, at}
const TTL = 5 * 60 * 1000;

export function didWebToUrl(did) {
  if (!did.startsWith('did:web:')) throw new Error(`Unsupported DID method: ${did}`);
  const parts = did.slice('did:web:'.length).split(':').map(decodeURIComponent);
  const host = parts.shift();
  const isLocal = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
  const scheme = isLocal || (config.allowHttp && host === config.host) ? 'http' : 'https';
  const path = parts.length ? `/${parts.join('/')}/did.json` : '/.well-known/did.json';
  // our own host is always reached by its public URL so the loopback rewrite applies
  const base = host === config.host ? config.origin : `${scheme}://${host}`;
  return `${base}${path}`;
}

// ---- did:key and did:jwk: the key IS the identifier, resolved locally (no network) ----
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function b58dec(str) {
  let n = 0n;
  for (const c of str) { const i = B58.indexOf(c); if (i < 0) throw new Error('bad base58'); n = n * 58n + BigInt(i); }
  let hex = n.toString(16); if (hex.length % 2) hex = `0${hex}`;
  const lead = str.match(/^1*/)[0].length;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(n === 0n ? '' : hex, 'hex')]);
}
export function b58enc(buf) {
  let n = BigInt(`0x${Buffer.from(buf).toString('hex') || '0'}`); let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of buf) { if (b === 0) out = `1${out}`; else break; }
  return out;
}
export function jwkFromDidKey(did) {
  const mb = did.slice('did:key:'.length);
  if (!mb.startsWith('z')) throw new Error('did:key must be base58btc (z...)');
  const bytes = b58dec(mb.slice(1));
  if (bytes[0] === 0xed && bytes[1] === 0x01) return { kty: 'OKP', crv: 'Ed25519', x: bytes.subarray(2).toString('base64url') };
  if (bytes[0] === 0x80 && bytes[1] === 0x24) {
    const pt = crypto.ECDH.convertKey(bytes.subarray(2), 'prime256v1', undefined, undefined, 'uncompressed');
    return { kty: 'EC', crv: 'P-256', x: pt.subarray(1, 33).toString('base64url'), y: pt.subarray(33).toString('base64url') };
  }
  throw new Error('did:key: only Ed25519 and P-256 are supported');
}
export function didKeyFromJwk(jwk) {
  if (jwk.kty === 'OKP') return `did:key:z${b58enc(Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(jwk.x, 'base64url')]))}`;
  if (jwk.kty === 'EC') {
    const unc = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
    const comp = crypto.ECDH.convertKey(unc, 'prime256v1', undefined, undefined, 'compressed');
    return `did:key:z${b58enc(Buffer.concat([Buffer.from([0x80, 0x24]), comp]))}`;
  }
  throw new Error('did:key: unsupported key');
}
export const didJwkFromJwk = (jwk) => `did:jwk:${Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(jwk).filter(([k]) => !['d', 'priv'].includes(k))))).toString('base64url')}`;
function localDoc(did) {
  let jwk; let frag;
  if (did.startsWith('did:jwk:')) { jwk = JSON.parse(Buffer.from(did.slice(8), 'base64url').toString()); frag = '0'; }
  else { jwk = jwkFromDidKey(did); frag = did.slice('did:key:'.length); }
  const id = `${did}#${frag}`;
  return { '@context': ['https://www.w3.org/ns/did/v1'], id: did, verificationMethod: [{ id, type: 'JsonWebKey', controller: did, publicKeyJwk: jwk }], authentication: [id], assertionMethod: [id] };
}

export async function resolveDid(did, { fresh = false } = {}) {
  if (did.startsWith('did:key:') || did.startsWith('did:jwk:')) return localDoc(did);
  const hit = cache.get(did);
  if (!fresh && hit && Date.now() - hit.at < TTL) return hit.doc;
  const doc = await getJson(didWebToUrl(did));
  if (doc.id !== did) throw new Error(`DID document id ${doc.id} does not match ${did}`);
  cache.set(did, { doc, at: Date.now() });
  return doc;
}
export const forgetDid = (did) => cache.delete(did);

// Returns the public JWK for a DID URL like did:web:host:issuers:x#key-1
export async function resolveKey(didUrl) {
  const [did] = didUrl.split('#');
  let doc = await resolveDid(did);
  const has = (d) => (d.verificationMethod || []).some((m) => m.id === didUrl || m.id === `#${didUrl.split('#')[1]}`);
  if (!has(doc) && !did.startsWith('did:key:') && !did.startsWith('did:jwk:')) doc = await resolveDid(did, { fresh: true }); // key added since we cached the document
  const vm = (doc.verificationMethod || []).find((m) => m.id === didUrl || m.id === `#${didUrl.split('#')[1]}`);
  if (!vm?.publicKeyJwk && (did.startsWith('did:key:') || did.startsWith('did:jwk:'))) return { publicJwk: doc.verificationMethod[0].publicKeyJwk, did, controller: did };
  // Multikey / Ed25519VerificationKey2020 (publicKeyMultibase), as published by Sunbird RC, Inji and many did:web issuers
  if (!vm?.publicKeyJwk && vm?.publicKeyMultibase) return { publicJwk: jwkFromDidKey(`did:key:${vm.publicKeyMultibase}`), did, controller: vm.controller };
  if (!vm?.publicKeyJwk) throw new Error(`Key ${didUrl} not found in DID document`);
  return { publicJwk: vm.publicKeyJwk, did, controller: vm.controller };
}

export const issuerDid = (slug) => `${config.didBase}:issuers:${slug}`;
export const verifierDid = (slug) => `${config.didBase}:verifiers:${slug}`;
export const walletDid = (id) => `${config.didBase}:wallets:${id}`;
export const memberDid = (walletId, userId) => `${config.didBase}:wallets:${walletId}:users:${userId}`;
