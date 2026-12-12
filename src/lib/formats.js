import zlib from 'node:zlib';
import { b64u, sha256, nowSec } from './util.js';
import { canonicalize, verify as joseVerify, algForJwk } from './jose.js';
import { parseJwt, verifyJwtSignature } from './crypto.js';
import { resolveKey as resolveDidKey, b58enc, b58dec } from './did.js';
import { validateChain } from './x509.js';
import { getJson } from './safefetch.js';
import { mdocKind, parseIssuerSigned } from './mdoc.js';
import jsonld from 'jsonld';
import { documentLoader } from './contexts.js';

// ----------------------------------------------------------------------------
// Credential formats beyond SD-JWT:
//   jwt_vc_json  W3C VC 2.0 secured with JOSE (VC-JOSE-COSE, typ vc+jwt); presented in a VP JWT
//   ldp_vc       W3C VC 2.0 JSON-LD with Data Integrity proofs:
//                  eddsa-jcs-2022 (Ed25519), ecdsa-jcs-2019 (P-256),
//                  mldsa44-jcs-2024 (ML-DSA-44, post-quantum, experimental W3C CCG draft)
//                presented in a VP with a Data Integrity proof (challenge = nonce, domain = audience)
// and the IETF Token Status List (2-bit statuses) used by SD-JWT VC.
// ----------------------------------------------------------------------------

export const FORMATS = ['vc+sd-jwt', 'dc+sd-jwt', 'jwt_vc_json', 'ldp_vc', 'mso_mdoc'];
export const SD_FORMATS = ['vc+sd-jwt', 'dc+sd-jwt'];
// formats where each claim can be shared on its own
export const SELECTIVE_FORMATS = ['vc+sd-jwt', 'dc+sd-jwt', 'mso_mdoc'];

export function detectFormat(input) {
  if (input && typeof input === 'object') return input.type?.includes?.('VerifiablePresentation') ? 'ldp_vp' : 'ldp_vc';
  const s = String(input);
  if (s.trim().startsWith('{')) return detectFormat(JSON.parse(s));
  const mk = mdocKind(s);
  if (mk) return mk === 'issuer_signed' ? 'mso_mdoc' : 'mdoc_device_response';
  if (s.includes('~')) {
    try { return parseJwt(s.split('~')[0]).header.typ === 'dc+sd-jwt' ? 'dc+sd-jwt' : 'vc+sd-jwt'; } catch { return 'unknown'; }
  }
  try {
    const p = parseJwt(s);
    if (p.payload.vp) return 'jwt_vp_json';
    if (p.payload.type?.includes?.('VerifiablePresentation')) return 'jwt_vp_json';
    return 'jwt_vc_json';
  } catch { return 'unknown'; }
}

// ---------------------------------------------------------------- issuer key resolution
// kid (DID URL) -> DID document; x5c -> trusted X.509 chain; otherwise JWT VC Issuer Metadata (/.well-known/jwt-vc-issuer).
export async function resolveIssuerKey(kid, { header = {}, iss } = {}) {
  if (header.x5c) {
    const ch = await validateChain(header.x5c);
    if (!ch.ok) throw new Error(`X.509: ${ch.detail}`);
    // when the issuer is a DID, its P-256 key must be the certified key (both trust frameworks agree)
    if (iss?.startsWith('did:')) {
      const did = await resolveDidKey(`${iss}#key-p256`).catch(() => null);
      if (did && (did.publicJwk.x !== ch.publicJwk.x || did.publicJwk.y !== ch.publicJwk.y)) throw new Error('certificate key is not the issuer DID key');
    }
    return { publicJwk: ch.publicJwk, via: `X.509 ${ch.subject}` };
  }
  if (kid && kid.startsWith('did:')) return { ...(await resolveDidKey(kid)), via: 'issuer DID' };
  if (iss?.startsWith('https://') || iss?.startsWith('http://')) {
    const u = new URL(iss);
    const meta = await getJson(`${u.origin}/.well-known/jwt-vc-issuer${u.pathname === '/' ? '' : u.pathname}`);
    if (meta.issuer !== iss) throw new Error('JWT VC issuer metadata does not match iss');
    const keys = meta.jwks?.keys || (meta.jwks_uri ? (await getJson(meta.jwks_uri)).keys : []);
    const k = keys.find((x) => !kid || x.kid === kid) || keys[0];
    if (!k) throw new Error('no key in JWT VC issuer metadata');
    return { publicJwk: k, via: 'JWT VC Issuer Metadata' };
  }
  throw new Error('no way to find the issuer key (no x5c, DID kid or https issuer)');
}

// ---------------------------------------------------------------- Data Integrity
// JCS cryptosuites (eddsa-jcs-2022, ecdsa-jcs-2019, mldsa44-jcs-2024) and RDF-canonicalised suites used across
// India Stack and older JSON-LD ecosystems: eddsa-rdfc-2022, ecdsa-rdfc-2019 and Ed25519Signature2020 (MOSIP Inji, Sunbird RC, DIGIT).
const SUITE_FOR_ALG = { EdDSA: 'eddsa-jcs-2022', ES256: 'ecdsa-jcs-2019', 'ML-DSA-44': 'mldsa44-jcs-2024' };
const ALG_FOR_SUITE = { ...Object.fromEntries(Object.entries(SUITE_FOR_ALG).map(([a, s]) => [s, a])), 'eddsa-rdfc-2022': 'EdDSA', 'ecdsa-rdfc-2019': 'ES256', Ed25519Signature2020: 'EdDSA' };
export const RDFC_SUITES = ['eddsa-rdfc-2022', 'ecdsa-rdfc-2019', 'Ed25519Signature2020'];
export const LDP_SUITES = ['eddsa-jcs-2022', 'eddsa-rdfc-2022', 'Ed25519Signature2020'];
const suiteOf = (p) => (p.type === 'DataIntegrityProof' ? p.cryptosuite : p.type);
const canon = (doc) => jsonld.canonize(doc, { algorithm: 'RDFC-1.0', format: 'application/n-quads', documentLoader, safe: true });
async function hashRdfc(doc, proofConfig) {
  return Buffer.concat([sha256(await canon(proofConfig)), sha256(await canon(doc))]);
}

function hashData(doc, proofConfig) {
  return Buffer.concat([sha256(canonicalize(proofConfig)), sha256(canonicalize(doc))]);
}

/** Add one Data Integrity proof (or one more, making a proof set). */
export function addProof(doc, signer, { proofPurpose = 'assertionMethod', challenge, domain, created = new Date().toISOString() } = {}) {
  const cryptosuite = SUITE_FOR_ALG[signer.alg];
  if (!cryptosuite) throw new Error(`No Data Integrity cryptosuite for ${signer.alg}`);
  const { proof: existing, ...unsecured } = doc;
  const proofConfig = { type: 'DataIntegrityProof', cryptosuite, created, verificationMethod: signer.kid, proofPurpose, ...(challenge ? { challenge } : {}), ...(domain ? { domain } : {}), '@context': unsecured['@context'] };
  const sig = signer.sign(hashData(unsecured, proofConfig));
  // JCS suites keep @context in the proof (the verifier hashes the proof as it is), as the W3C suites and Digital Bazaar do
  const proof = { ...proofConfig, proofValue: `z${b58enc(sig)}` };
  if (!proof['@context']) delete proof['@context'];
  const proofs = existing ? [].concat(existing, proof) : proof;
  return { ...unsecured, proof: proofs };
}

/** Add a proof with an RDF-canonicalised suite (eddsa-rdfc-2022 or Ed25519Signature2020). */
export async function addProofRdfc(doc, signer, { suite = 'eddsa-rdfc-2022', proofPurpose = 'assertionMethod', challenge, domain, created = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') } = {}) {
  if (ALG_FOR_SUITE[suite] !== signer.alg || !RDFC_SUITES.includes(suite)) throw new Error(`${suite} needs a ${ALG_FOR_SUITE[suite]} key`);
  const { proof: existing, ...unsecured } = doc;
  const base = suite === 'Ed25519Signature2020' ? { type: 'Ed25519Signature2020' } : { type: 'DataIntegrityProof', cryptosuite: suite };
  const proofConfig = { ...base, created, verificationMethod: signer.kid, proofPurpose, ...(challenge ? { challenge } : {}), ...(domain ? { domain } : {}), '@context': unsecured['@context'] };
  const sig = signer.sign(await hashRdfc(unsecured, proofConfig));
  const { '@context': _c, ...proof } = proofConfig; // eslint-disable-line no-unused-vars
  proof.proofValue = `z${b58enc(sig)}`;
  return { ...unsecured, proof: existing ? [].concat(existing, proof) : proof };
}

/** Verify every proof on a document. expect: { proofPurpose, challenge, domain, controller } */
export async function verifyProofs(doc, expect = {}) {
  const { proof, ...unsecured } = doc;
  const proofs = [].concat(proof || []);
  const results = [];
  if (!proofs.length) return { ok: false, results: [{ ok: false, detail: 'no proof' }] };
  for (const p of proofs) {
    try {
      const suite = suiteOf(p);
      if (!ALG_FOR_SUITE[suite] || (p.type !== 'DataIntegrityProof' && p.type !== 'Ed25519Signature2020')) throw new Error(`unsupported proof ${p.type}${p.cryptosuite ? `/${p.cryptosuite}` : ''}`);
      if (expect.proofPurpose && p.proofPurpose !== expect.proofPurpose) throw new Error(`proof purpose ${p.proofPurpose}`);
      if (expect.challenge !== undefined && p.challenge !== expect.challenge) throw new Error('challenge (nonce) does not match');
      if (expect.domain !== undefined && p.domain !== expect.domain) throw new Error('domain (audience) does not match');
      if (expect.controller && !p.verificationMethod.startsWith(`${expect.controller}#`)) throw new Error('signed by a key of another party');
      const { publicJwk } = await resolveDidKey(p.verificationMethod);
      if (algForJwk(publicJwk) !== ALG_FOR_SUITE[suite]) throw new Error('key type does not match the cryptosuite');
      const { proofValue, ...cfg } = p;
      if (!proofValue?.startsWith('z')) throw new Error('proofValue must be multibase base58btc');
      // a proof that carries @context is hashed as it is (and its context must lead the document's); older BTN proofs use the document's
      if (cfg['@context'] && JSON.stringify([].concat(unsecured['@context']).slice(0, [].concat(cfg['@context']).length)) !== JSON.stringify([].concat(cfg['@context']))) throw new Error('proof @context does not match the document');
      const cfgCtx = RDFC_SUITES.includes(suite) ? { ...cfg, '@context': unsecured['@context'] } : (cfg['@context'] ? cfg : { ...cfg, '@context': unsecured['@context'] });
      const data = RDFC_SUITES.includes(suite) ? await hashRdfc(unsecured, cfgCtx) : hashData(unsecured, cfgCtx);
      const ok = joseVerify(publicJwk, data, b58dec(proofValue.slice(1)), ALG_FOR_SUITE[suite]);
      results.push({ ok, cryptosuite: suite, verificationMethod: p.verificationMethod, detail: ok ? `${suite} verified${RDFC_SUITES.includes(suite) ? ' (RDF canonicalisation)' : ''}` : `${suite} signature invalid` });
    } catch (e) {
      results.push({ ok: false, cryptosuite: suiteOf(p), detail: e.message });
    }
  }
  return { ok: results.every((r) => r.ok), results };
}

// ---------------------------------------------------------------- presentations for non-SD formats
export function vpJwt(vcJwt, signer, { holder, aud, nonce }) {
  return signer.signJwt({ typ: 'JWT' }, {
    iss: holder, aud, nonce, iat: nowSec(), exp: nowSec() + 600, jti: `urn:uuid:${crypto.randomUUID()}`,
    vp: { '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiablePresentation'], holder, verifiableCredential: [vcJwt] },
  });
}
export function vpLdp(vc, signer, { holder, aud, nonce }) {
  const vp = { '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiablePresentation'], holder, verifiableCredential: [vc] };
  return addProof(vp, signer, { proofPurpose: 'authentication', challenge: nonce, domain: aud });
}

// Unwrap a VP (JWT or JSON-LD), check the holder's proof, return the single credential inside.
export async function openVp(input, { aud, nonce }) {
  const checks = [];
  if (typeof input === 'string') {
    const p = parseJwt(input);
    const holder = p.payload.iss;
    const kid = p.header.kid;
    let ok = false;
    try { ok = !!kid && kid.startsWith(`${holder}#`) && verifyJwtSignature(p, (await resolveDidKey(kid)).publicJwk); } catch { ok = false; }
    const fresh = Math.abs(nowSec() - (p.payload.iat || 0)) < 600;
    const good = ok && p.payload.aud === aud && p.payload.nonce === nonce && fresh;
    checks.push({ id: 'holder_binding', label: 'Presented by the holder it was issued to', ok: good, detail: good ? 'VP JWT signed by the holder (audience and nonce match)' : 'VP JWT signature, audience, nonce or age failed' });
    return { holder, credential: p.payload.vp?.verifiableCredential?.[0], checks };
  }
  const r = await verifyProofs(input, { proofPurpose: 'authentication', challenge: nonce, domain: aud, controller: input.holder });
  checks.push({ id: 'holder_binding', label: 'Presented by the holder it was issued to', ok: r.ok, detail: r.ok ? 'VP Data Integrity proof by the holder (challenge and domain match)' : r.results.map((x) => x.detail).join('; ') });
  return { holder: input.holder, credential: [].concat(input.verifiableCredential || [])[0], checks };
}

// ---------------------------------------------------------------- IETF Token Status List (2 bits per entry)
// 0 VALID, 1 INVALID (revoked), 2 SUSPENDED. Entry i lives in byte floor(i*bits/8), least significant bits first.
export function tslEncode(statuses, bits = 2) {
  const buf = Buffer.alloc(Math.ceil((statuses.length * bits) / 8));
  statuses.forEach((v, i) => { const pos = i * bits; buf[pos >> 3] |= (v & ((1 << bits) - 1)) << (pos & 7); });
  return b64u.enc(zlib.deflateSync(buf));
}
export function tslRead(lst, bits, idx) {
  const buf = zlib.inflateSync(b64u.dec(lst));
  const pos = idx * bits;
  if ((pos >> 3) >= buf.length) throw new Error('status index out of range');
  return (buf[pos >> 3] >> (pos & 7)) & ((1 << bits) - 1);
}

// ---------------------------------------------------------------- post-quantum anchor digest
// SHA-256 over the part of a credential the issuer signed, the same whether it is stored or presented:
//   SD-JWT: the issuer JWT · JWT VC: the JWT · JSON-LD: JCS of the credential without its proof · mdoc: the signed MSO
export function anchorDigest(format, cred) {
  if (format === 'vc+sd-jwt' || format === 'dc+sd-jwt') return b64u.enc(sha256(String(cred).split('~')[0]));
  if (format === 'jwt_vc_json') return b64u.enc(sha256(String(cred)));
  if (format === 'ldp_vc') { const d = typeof cred === 'string' ? JSON.parse(cred) : cred; const { proof: _p, ...u } = d; return b64u.enc(sha256(canonicalize(u))); } // eslint-disable-line no-unused-vars
  if (format === 'mso_mdoc') return b64u.enc(sha256(Buffer.from(parseIssuerSigned(cred).issuerAuth[2])));
  return null;
}
export const anchorMessage = (jti, digests) => `btn-pq-anchor:v1:${jti}:${[...digests].sort().join(',')}`;
