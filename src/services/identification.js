import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, notFound, nowSec } from '../lib/util.js';
import { parseJwt, verifyJwtSignature, decrypt } from '../lib/crypto.js';
import { resolveKey, resolveDid } from '../lib/did.js';
import { thumbprint } from '../lib/jose.js';
import { getSigner, ensureKey } from '../lib/keystore.js';
import { getJson } from '../lib/safefetch.js';
import { vctFor, typeForVct, dcOut } from '../lib/vct.js';
import { companion } from '../lib/pq.js';
import { trustAnchorDid } from './trustProtocols.js';
import { getType } from './credentialTypes.js';
import { buildPresentation } from './present.js';
import { audit } from './audit.js';
import { verifyCredential } from './verify.js';
import { walletUnitProof, providerDid } from './walletProvider.js';

// ----------------------------------------------------------------------------
// MUTUAL IDENTIFICATION (from WE BUILD ADR "mutual identification" and ETSI TS 119 475)
//
// Before a business shares anything, it should know WHO is asking and WHETHER they may ask for this.
// A request can carry `verifier_info` (OpenID4VP 1.0, section 5.11):
//   registration_cert  a relying party registration certificate (rc-wrp+jwt) from a registrar: who the verifier is,
//                      and exactly which credentials and details it is registered to ask for. The wallet flags any
//                      request that asks for more ("over-asking").
//   btn_identity       the requesting wallet's own IEC DIA, presented with a key-binding JWT (nonce + aud = this
//   ebwoid             request), so it cannot be copied into someone else's request. WE BUILD uses "ebwoid" the same way.
// ----------------------------------------------------------------------------

export const ENTITLEMENT_SP = 'https://uri.etsi.org/19475/Entitlement/Service_Provider';
const registryUri = (id) => `${config.origin}/registrar/relying-parties/${id}`;

// ---------------------------------------------------------------- the registrar (platform admin)
export async function registerRelyingParty({ clientId, name, legalName, identifier, country = 'IN', purpose, credentials, entitlements, validDays = 365, verifierId = null } = {}, actor = 'admin') {
  if (!String(clientId || '').trim()) throw bad('clientId (the verifier DID or client_id) is required', 'bad_request');
  if (!String(name || '').trim()) throw bad('name is required', 'bad_request');
  if (!String(purpose || '').trim()) throw bad('purpose is required (what the data is used for)', 'bad_request');
  if (!Array.isArray(credentials) || !credentials.length) throw bad('List the credentials this relying party may ask for', 'bad_request');
  const creds = [];
  for (const c of credentials) {
    const t = await getType(c.type);
    if (!t) throw bad(`Unknown credential type: ${c.type}`, 'unknown_type');
    const vct = vctFor(c.type);
    const names = [...new Set([].concat(c.claims || []).map(String))];
    creds.push({ format: 'dc+sd-jwt', meta: { vct_values: [vct] }, claim: names.map((n) => ({ path: [dcOut(vct, n)] })) });
    creds.push({ format: 'ldp_vc', meta: { type_values: [['VerifiableCredential', c.type]] }, claim: names.map((n) => ({ path: ['credentialSubject', n] })) });
  }
  const id = uuid();
  const days = Math.min(Math.max(Number(validDays) || 365, 1), 365); // ETSI: at most 12 months
  const exp = nowSec() + days * 86400;
  const payload = {
    name: String(name).trim(), sub_ln: String(legalName || name).trim(), sub: String(identifier || clientId).trim(), country: String(country).toUpperCase().slice(0, 2),
    registry_uri: registryUri(id), srv_description: [[{ lang: 'en', value: String(purpose).trim().slice(0, 300) }]],
    entitlements: entitlements?.length ? entitlements : [ENTITLEMENT_SP], purpose: [{ lang: 'en', value: String(purpose).trim().slice(0, 300) }],
    credentials: creds, policy_id: ['0.4.0.19475.3.1'], public_body: false,
    client_id: String(clientId).trim(), // BTN binding: the certificate names the client_id it belongs to, so no one else can use it
    iss: trustAnchorDid(), iat: nowSec(), exp,
  };
  const signer = await getSigner(await ensureKey(trustAnchorDid(), 'ES256', 'trust-anchor', 'trust-anchor'));
  const cert = signer.signJwt({ typ: 'rc-wrp+jwt' }, payload);
  await db.query(`insert into rp_registrations(id, client_id, verifier_id, name, legal_name, identifier, country, entitlements, purpose, credentials, cert, expires_at)
    values($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb,$11,$12)`, [id, payload.client_id, verifierId, payload.name, payload.sub_ln, payload.sub, payload.country, j(payload.entitlements), String(purpose).trim(),
    j(credentials.map((c) => ({ type: c.type, claims: [].concat(c.claims || []) }))), cert, new Date(exp * 1000)]);
  await audit({ actor, action: 'registrar.registered', target: payload.client_id, detail: { id, types: credentials.map((c) => c.type) } });
  return { id, cert, pq: await companion(cert, trustAnchorDid()), registryUri: payload.registry_uri, expiresAt: new Date(exp * 1000).toISOString() };
}
export const listRegistrations = () => db.query('select id, client_id, name, legal_name, identifier, country, purpose, credentials, status, created_at, expires_at from rp_registrations order by created_at desc');
export async function revokeRegistration(id, actor = 'admin') {
  const r = await db.one("update rp_registrations set status='revoked' where id=$1 returning id", [id]);
  if (!r) throw notFound('Registration not found');
  await audit({ actor, action: 'registrar.revoked', target: id });
  return { ok: true };
}
// Public registry entry (what registry_uri points at). No personal data: it is a business register.
export async function registrationEntry(id) {
  const r = await db.one('select * from rp_registrations where id=$1', [id]);
  if (!r) return null;
  const status = r.status === 'active' && new Date(r.expires_at) < new Date() ? 'expired' : r.status;
  return { id: r.id, client_id: r.client_id, name: r.name, legal_name: r.legal_name, identifier: r.identifier, country: r.country, purpose: r.purpose, entitlements: r.entitlements,
    credentials: r.credentials, status, registered_at: r.created_at, expires_at: r.expires_at };
}
export async function registrationCertFor(clientIds) {
  const r = await db.one("select cert from rp_registrations where client_id = any($1::text[]) and status='active' and expires_at > now() order by created_at desc limit 1", [[].concat(clientIds)]);
  return r?.cert || null;
}

// ---------------------------------------------------------------- the asking wallet proves who it is
// A presentation of the wallet's own identity credential, bound to THIS request (aud = client_id, nonce).
export async function identityVerifierInfo(wallet, { aud, nonce }) {
  const out = [];
  for (const [type, format, reveal] of [['IECDIACredential', 'btn_identity', ['legalName', 'status']], ['EBWOIDCredential', 'ebwoid', ['euid', 'name']]]) {
    const row = await db.one("select * from credentials where wallet_id=$1 and type=$2 and status='valid' and is_current and holder_member_id is null and format in ('vc+sd-jwt','dc+sd-jwt') order by created_at desc limit 1", [wallet.id, type]);
    if (!row) continue;
    const t = await getType(type);
    const claims = JSON.parse(decrypt(row.claims_enc));
    const { vp } = await buildPresentation(row, claims, t?.sd_claims || [], { reveal: reveal.filter((n) => n in claims), aud, nonce });
    out.push({ format, data: vp });
  }
  out.push({ format: 'ebw_wallet_unit', data: await walletUnitProof(wallet, { aud, nonce }) });
  const cert = await registrationCertFor([wallet.did]);
  if (cert) out.push({ format: 'registration_cert', data: cert });
  return out;
}

// ---------------------------------------------------------------- the answering wallet checks verifier_info
const base = (did) => String(did || '').split('#')[0].split(':users:')[0];
// Is a verified credential bound to (a key of) this DID? DID-bound formats name the holder; IETF SD-JWT VC and mdoc
// carry only a key (cnf.jwk), so look for that key in the DID document.
export async function boundTo(res, did) {
  if (!did) return false;
  if (res.holderDid && String(res.holderDid).startsWith('did:')) return base(res.holderDid) === base(did);
  const jwk = res.payload?.cnf?.jwk;
  if (!jwk) return false;
  try {
    const doc = await resolveDid(base(did));
    const tp = thumbprint(jwk);
    return (doc.verificationMethod || []).some((m) => m.publicKeyJwk && thumbprint(m.publicKeyJwk) === tp);
  } catch { return false; }
}

async function checkRegistrationCert(cert, { clientIds, simple }) {
  const p = parseJwt(cert);
  const { header, payload } = p;
  if (header.typ !== 'rc-wrp+jwt') throw new Error('not an rc-wrp+jwt');
  const iss = String(header.kid || '').split('#')[0];
  const trustedRegistrar = iss === trustAnchorDid() || !!(await db.one("select 1 as x from trust_registry where issuer_did=$1 and credential_type='RPRegistrationCertificate' and status='active'", [iss]));
  if (!trustedRegistrar) throw new Error(`issued by ${iss}, which is not a trusted registrar`);
  const { publicJwk } = await resolveKey(header.kid);
  if (!verifyJwtSignature(p, publicJwk)) throw new Error('signature is invalid');
  if (payload.exp && payload.exp < nowSec()) throw new Error('expired');
  if (payload.client_id && !clientIds.includes(payload.client_id)) throw new Error(`belongs to ${payload.client_id}, not to this verifier`);
  if (payload.registry_uri) {
    const reg = await getJson(payload.registry_uri).catch(() => null);
    if (reg && reg.status !== 'active') throw new Error(`registration is ${reg.status}`);
  }
  // over-asking: anything requested that the registration does not list
  const entitled = new Map();
  for (const c of payload.credentials || []) {
    const types = [...(c.meta?.vct_values || []).map(typeForVct), ...(c.meta?.type_values || []).map((tv) => [].concat(tv).filter((x) => x !== 'VerifiableCredential').pop())];
    const names = (c.claim || []).map((cl) => String([].concat(cl.path).pop()).replace(/^x_/, ''));
    for (const t of types) entitled.set(t, new Set([...(entitled.get(t) || []), ...names, ...(t === 'EBWOIDCredential' && names.includes('id') ? ['euid'] : [])]));
  }
  const over = [];
  for (const q of simple?.credentials || []) {
    const allowed = entitled.get(q.type);
    if (!allowed) { over.push(`${q.type} (not registered at all)`); continue; }
    for (const cl of q.claims || []) if (!allowed.has(cl.name)) over.push(`${q.type}: ${cl.name}`);
  }
  return { verified: true, registrar: iss, name: payload.name, legalName: payload.sub_ln, identifier: payload.sub, country: payload.country, purpose: payload.purpose?.[0]?.value || '',
    entitlements: payload.entitlements || [], registryUri: payload.registry_uri, overAsking: over };
}

// "<BWUA>~<KB-JWT>": a wallet provider vouches for the wallet unit's keys; the key-binding JWT ties it to this request
async function checkWalletUnit(data, { aud, nonce, identityDid }) {
  const [att, kb] = String(data).split('~');
  const a = parseJwt(att);
  const iss = String(a.header.kid || '').split('#')[0];
  const known = iss === providerDid() || !!(await db.one("select 1 as x from trust_registry where issuer_did=$1 and credential_type='WalletProvider' and status='active'", [iss]));
  if (a.header.typ !== 'key-attestation+jwt' || !known) throw new Error('not from a known wallet provider');
  if (!verifyJwtSignature(a, (await resolveKey(a.header.kid)).publicJwk)) throw new Error('attestation signature is invalid');
  if (a.payload.exp && a.payload.exp < nowSec()) throw new Error('attestation expired');
  const k = parseJwt(kb);
  const keyOk = (a.payload.attested_keys || []).some((jwk) => jwk.kty === 'EC' && verifyJwtSignature(k, jwk));
  if (!keyOk || k.payload.aud !== aud || k.payload.nonce !== nonce) throw new Error('key binding does not match this request');
  const bound = !!identityDid && base(a.payload.sub) === base(identityDid);
  return { verified: bound, provider: iss, keyStorage: a.payload.key_storage || [], deployment: a.payload.server_key_attestation?.deployment || null, problem: bound ? null : 'attests a different wallet' };
}

async function checkIdentityPresentation(format, data, { aud, nonce, identityDid }) {
  const res = await verifyCredential(data, { expectKb: { aud, nonce }, partial: true, strictStatus: false });
  const bound = await boundTo(res, identityDid);
  const ok = res.ok && bound;
  return { format, verified: ok, type: res.type, issuer: res.issuer, issuerName: res.trust?.name || null, holder: base(res.holderDid),
    name: res.subject?.legalName || res.subject?.name || null, identifiers: { ...(res.subject?.iec ? { IEC: res.subject.iec } : {}), ...(res.subject?.euid ? { EUID: res.subject.euid } : {}) },
    problem: ok ? null : !bound ? 'The identity credential belongs to someone other than the requester' : (res.checks.find((c) => !c.ok)?.detail || 'Did not verify') };
}

/** Check a request's verifier_info. p = raw request payload; identity = verified client identity (DID or client_id). */
export async function checkVerifierInfo(p, { identity, simple, verified }) {
  const list = Array.isArray(p.verifier_info) ? p.verifier_info.slice(0, 5) : [];
  const out = { registration: null, requester: null, walletUnit: null, problems: [] };
  for (const item of list) {
    if (!item || typeof item.data !== 'string' || item.data.length > 20000) continue;
    try {
      if (item.format === 'registration_cert') out.registration = await checkRegistrationCert(item.data, { clientIds: [p.client_id, identity].filter(Boolean), simple });
      else if (item.format === 'ebw_wallet_unit') out.walletUnit = await checkWalletUnit(item.data, { aud: p.client_id, nonce: p.nonce, identityDid: verified && String(identity).startsWith('did:') ? identity : null });
      else if (['btn_identity', 'ebwoid'].includes(item.format) && !out.requester?.verified) {
        // only a verifier that proved its DID can be matched to an identity credential
        out.requester = await checkIdentityPresentation(item.format, item.data, { aud: p.client_id, nonce: p.nonce, identityDid: verified && String(identity).startsWith('did:') ? identity : null });
      }
    } catch (e) {
      out.problems.push(`${item.format}: ${e.message}`);
    }
  }
  return out;
}
