import 'reflect-metadata'; // required by @peculiar/x509
import crypto, { webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { db } from '../db.js';
import { encrypt, decrypt } from './crypto.js';
import { sha256b64u } from './util.js';
import { publicOnly } from './jose.js';

x509.cryptoProvider.set(webcrypto);

// ----------------------------------------------------------------------------
// X.509 for HAIP / EU-style trust:
//   - a TEST certificate authority ("BTN Test Trust Anchor CA") created on first use,
//   - leaf certificates for verifiers (client_id x509_san_dns / x509_hash) and issuers (x5c in credentials),
//   - chain validation against the trusted roots (the CA here, plus any in X509_TRUSTED_ROOTS).
// In production the roots come from the BTN / DGFT trust list (or an ETSI TS 119 612 trusted list).
// ----------------------------------------------------------------------------

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const importPriv = (jwk) => webcrypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
const importPub = (jwk) => webcrypto.subtle.importKey('jwk', publicOnly(jwk), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);

export const derB64 = (cert) => Buffer.from(cert.rawData).toString('base64'); // x5c uses standard base64
export const certHash = (derBase64) => sha256b64u(Buffer.from(derBase64, 'base64')); // x509_hash value

async function caRow() {
  let row = await db.one("select * from x509_store where name='test-ca'");
  if (row) return row;
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: crypto.randomBytes(8).toString('hex'), name: 'CN=BTN Test Trust Anchor CA, O=BTN Open Wallet (test only), C=IN',
    notBefore: new Date(Date.now() - 86400000), notAfter: new Date(Date.now() + 5 * 365 * 86400000), signingAlgorithm: ALG, keys,
    extensions: [new x509.BasicConstraintsExtension(true, 1, true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(keys.publicKey)],
  });
  const privJwk = await webcrypto.subtle.exportKey('jwk', keys.privateKey);
  await db.query("insert into x509_store(name, cert_der, private_enc) values('test-ca',$1,$2) on conflict (name) do nothing", [derB64(cert), encrypt(JSON.stringify(privJwk))]);
  return db.one("select * from x509_store where name='test-ca'");
}
export async function testCa() {
  const r = await caRow();
  return { cert: new x509.X509Certificate(Buffer.from(r.cert_der, 'base64')), der: r.cert_der, privJwk: JSON.parse(decrypt(r.private_enc)) };
}

// Issue (once) a leaf certificate for a P-256 key, with a DNS name and/or URI SAN.
export async function leafFor(name, publicJwk, { dns, uri, cn }) {
  const existing = await db.one('select cert_der from x509_store where name=$1', [name]);
  if (existing) return existing.cert_der;
  const ca = await testCa();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: crypto.randomBytes(8).toString('hex'), issuer: ca.cert.subject, subject: `CN=${cn || dns || name}, O=BTN Open Wallet (test only), C=IN`,
    notBefore: new Date(Date.now() - 86400000), notAfter: new Date(Date.now() + 2 * 365 * 86400000), signingAlgorithm: ALG,
    publicKey: await importPub(publicJwk), signingKey: await importPriv(ca.privJwk),
    extensions: [new x509.BasicConstraintsExtension(false, undefined, true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.SubjectAlternativeNameExtension([...(dns ? [{ type: 'dns', value: dns }] : []), ...(uri ? [{ type: 'url', value: uri }] : [])])],
  });
  const der = derB64(cert);
  await db.query('insert into x509_store(name, cert_der) values($1,$2) on conflict (name) do nothing', [name, der]);
  return der;
}

// Trusted roots: the test CA (if enabled) and any extra PEM/base64 roots from configuration.
export async function trustedRoots() {
  const roots = [];
  if (process.env.X509_TRUST_TEST_CA !== 'false') roots.push((await testCa()).cert);
  for (const r of (process.env.X509_TRUSTED_ROOTS || '').split(/[,\s]+/).filter(Boolean)) {
    try { roots.push(new x509.X509Certificate(r.includes('BEGIN') ? r : Buffer.from(r, 'base64'))); } catch { /* skip bad root */ }
  }
  return roots;
}

/**
 * Validate an x5c chain (leaf first). Returns { ok, leaf, publicJwk, dnsNames, uris, subject, detail }.
 */
export async function validateChain(x5c) {
  try {
    if (!Array.isArray(x5c) || !x5c.length) throw new Error('no certificate chain');
    const certs = x5c.map((c) => new x509.X509Certificate(Buffer.from(c, 'base64')));
    const now = new Date();
    for (const c of certs) if (c.notBefore > now || c.notAfter < now) throw new Error(`certificate ${c.subject} is not within its validity period`);
    for (let i = 0; i < certs.length - 1; i++) if (!(await certs[i].verify({ publicKey: await certs[i + 1].publicKey.export(), signatureOnly: true }))) throw new Error('chain signature broken');
    const roots = await trustedRoots();
    const top = certs[certs.length - 1];
    let anchored = false;
    for (const r of roots) {
      if (Buffer.from(r.rawData).equals(Buffer.from(top.rawData))) { anchored = true; break; }
      if (top.issuer === r.subject && (await top.verify({ publicKey: await r.publicKey.export(), signatureOnly: true }))) { anchored = true; break; }
    }
    if (!anchored) throw new Error('chain does not lead to a trusted root');
    const leaf = certs[0];
    const san = leaf.getExtension(x509.SubjectAlternativeNameExtension);
    const names = san ? san.names.toJSON() : [];
    const publicJwk = await webcrypto.subtle.exportKey('jwk', await leaf.publicKey.export({ name: 'ECDSA', namedCurve: 'P-256' }, ['verify']));
    return { ok: true, leaf, subject: leaf.subject, publicJwk: { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y },
      dnsNames: names.filter((n) => n.type === 'dns').map((n) => n.value), uris: names.filter((n) => n.type === 'url').map((n) => n.value), detail: `Trusted chain: ${leaf.subject}` };
  } catch (e) {
    return { ok: false, detail: e.message };
  }
}
