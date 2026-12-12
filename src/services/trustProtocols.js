import { db } from '../db.js';
import { config } from '../config.js';
import { createKey, getSigner, ensureKey, getPublicJwk } from '../lib/keystore.js';
import { thumbprint, publicOnly } from '../lib/jose.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { resolveKey } from '../lib/did.js';
import { getJson, request as httpRequest } from '../lib/safefetch.js';
import { bad, notFound, nowSec } from '../lib/util.js';
import { isTrusted } from './trust.js';
import { issuerMetadata, authServerMetadata } from './issuer.js';

// ----------------------------------------------------------------------------
// Three open ways for others to ask "who is trusted to do what" here:
//   1. ToIP Trust Registry Query Protocol (TRQP) v2.0   - "DNS for trust", read-only queries
//   2. OpenID Federation 1.0                           - signed entity statements and trust chains to a Trust Anchor
//   3. DIF Well-Known DID Configuration (Linked Domains) - proves our DIDs belong to this web domain
// All read from the same trust registry, so they always agree.
// ----------------------------------------------------------------------------

export const trustAnchorDid = () => `${config.didBase}:trust-anchor`;
export const TA_ID = () => config.origin; // OpenID Federation entity identifier of the BTN (test) Trust Anchor
export async function ensureTrustAnchorKeys() {
  if (!(await db.one('select 1 as x from keys where did_url=$1', [`${trustAnchorDid()}#key-1`]))) await createKey('trust-anchor', 'trust-anchor', trustAnchorDid());
  await ensureKey(trustAnchorDid(), 'ES256', 'trust-anchor', 'trust-anchor');
}

// ---------------------------------------------------------------- 1. TRQP v2.0
const ACTIONS = {
  issue: 'Issue credentials of the given type (resource = credential type)',
  verify: 'Request and verify credentials as a relying party (resource = purpose code or *)',
  'provide-wallet': 'Operate a wallet whose attestations issuers accept (resource = *)',
  anchor: 'Act as a trust anchor (resource = *)',
};
export function trqpMetadata() {
  return { trqp_version: '2.0', authority_id: trustAnchorDid(), name: 'BTN Open Wallet trust registry', description: 'Who may issue, verify and provide wallets in this BTN deployment',
    actions: ACTIONS, endpoints: { authorization: `${config.origin}/trqp/authorization`, recognition: `${config.origin}/trqp/recognition` },
    recognized_registries: config.recognizedRegistries };
}
export async function trqpAuthorization(body) {
  const { entity_id: entity, authority_id: authority, action, resource } = body || {};
  if (!entity || !action) throw bad('entity_id and action are required', 'invalid_request');
  const time = new Date().toISOString();
  const base = { entity_id: entity, authority_id: authority || trustAnchorDid(), action, resource: resource ?? null, time_requested: body.context?.time || time, time_evaluated: time };
  if (authority && authority !== trustAnchorDid()) return { ...base, authorized: false, message: 'This registry answers only for its own authority; see recognition' };
  let authorized = false; let message = '';
  if (action === 'issue') {
    const t = await isTrusted(entity, resource);
    authorized = !!t.trusted; message = authorized ? `${t.name || entity} is listed to issue ${resource}` : `Not listed to issue ${resource} (${t.status || 'not listed'})`;
  } else if (action === 'verify') {
    const v = await db.one('select name from verifiers where did=$1', [entity]);
    authorized = !!v; message = v ? `${v.name} is a registered relying party` : 'Not a registered relying party';
  } else if (action === 'provide-wallet') {
    authorized = config.walletProviders.includes(entity); message = authorized ? 'Trusted wallet provider' : 'Not a trusted wallet provider';
  } else if (action === 'anchor') {
    authorized = entity === trustAnchorDid(); message = authorized ? 'This is the trust anchor' : 'Not a trust anchor here';
  } else throw bad(`Unknown action ${action}`, 'invalid_request');
  return { ...base, authorized, message };
}
export async function trqpRecognition(body) {
  const { entity_id: entity, authority_id: authority } = body || {};
  if (!entity) throw bad('entity_id is required', 'invalid_request');
  const time = new Date().toISOString();
  const recognized = entity === trustAnchorDid() || config.recognizedRegistries.includes(entity);
  return { entity_id: entity, authority_id: authority || trustAnchorDid(), action: 'recognize', resource: body.resource || 'trust-registry', recognized,
    time_requested: time, time_evaluated: time, message: recognized ? 'Recognised registry' : 'Not recognised by this registry' };
}

// ---------------------------------------------------------------- 2. OpenID Federation 1.0
const fedKey = async (did) => {
  const kid = await ensureKey(did, 'ES256');
  const jwk = await getPublicJwk(kid);
  return { kid, jwk: { ...publicOnly(jwk), kid: thumbprint(jwk), use: 'sig', alg: 'ES256' } };
};
const sign = async (did, typ, payload) => { const { kid, jwk } = await fedKey(did); return (await getSigner(kid)).signJwt({ typ, kid: jwk.kid }, payload, { kid: false }); };
const TRUST_MARK = () => `${config.origin}/trust-marks/btn-trusted-issuer`;

async function subordinates() {
  const issuers = await db.query('select slug, name, did, id from issuers order by created_at');
  const verifiers = await db.query('select slug, name, did, id from verifiers order by created_at');
  return [
    ...issuers.map((i) => ({ eid: `${config.origin}/issuers/${i.slug}`, did: i.did, name: i.name, kind: 'issuer', slug: i.slug })),
    ...verifiers.map((v) => ({ eid: `${config.origin}/verifiers/${v.slug}`, did: v.did, name: v.name, kind: 'verifier', slug: v.slug })),
    { eid: `${config.origin}/wallet-provider`, did: `${config.didBase}:wallet-provider`, name: 'BTN Open Wallet (wallet provider)', kind: 'wallet_provider' },
  ];
}
async function findSub(eid) {
  const s = (await subordinates()).find((x) => x.eid === eid);
  if (!s) throw notFound('Unknown entity');
  return s;
}
async function metadataFor(s) {
  const fed = { organization_name: s.name, homepage_uri: config.origin };
  if (s.kind === 'issuer') return { federation_entity: fed, openid_credential_issuer: await issuerMetadata(s.slug), oauth_authorization_server: await authServerMetadata(s.slug) };
  if (s.kind === 'verifier') {
    const { jwk } = await fedKey(s.did);
    return { federation_entity: fed, openid_credential_verifier: { client_name: s.name, client_id: `openid_federation:${s.eid}`, jwks: { keys: [jwk] }, request_object_signing_alg_values_supported: ['ES256'],
      vp_formats_supported: { 'dc+sd-jwt': {}, 'vc+sd-jwt': {}, jwt_vc_json: {}, ldp_vc: {}, mso_mdoc: {} }, response_uris_prefix: `${config.origin}/verifier/response/` } };
  }
  return { federation_entity: fed, wallet_provider: { wallet_attestation_signing_did: s.did } };
}
async function trustMarksFor(s) {
  if (s.kind !== 'issuer') return [];
  const listed = await db.one("select 1 as x from trust_registry where issuer_did=$1 and status='active' limit 1", [s.did]);
  if (!listed) return [];
  return [{ trust_mark_type: TRUST_MARK(), trust_mark: await sign(trustAnchorDid(), 'trust-mark+jwt', { iss: TA_ID(), sub: s.eid, trust_mark_type: TRUST_MARK(), iat: nowSec(), exp: nowSec() + 86400 }) }];
}

export async function entityConfiguration(eid) {
  if (eid === TA_ID()) {
    const { jwk } = await fedKey(trustAnchorDid());
    return sign(trustAnchorDid(), 'entity-statement+jwt', { iss: eid, sub: eid, iat: nowSec(), exp: nowSec() + 86400, jwks: { keys: [jwk] },
      metadata: { federation_entity: { organization_name: 'BTN Trust Anchor (test)', federation_fetch_endpoint: `${config.origin}/federation/fetch`, federation_list_endpoint: `${config.origin}/federation/list`,
        federation_resolve_endpoint: `${config.origin}/federation/resolve`, federation_trust_mark_status_endpoint: `${config.origin}/federation/trust_mark_status` } },
      trust_mark_issuers: { [TRUST_MARK()]: [TA_ID()] } });
  }
  const s = await findSub(eid);
  const { jwk } = await fedKey(s.did);
  return sign(s.did, 'entity-statement+jwt', { iss: eid, sub: eid, iat: nowSec(), exp: nowSec() + 86400, jwks: { keys: [jwk] }, metadata: await metadataFor(s), authority_hints: [TA_ID()], trust_marks: await trustMarksFor(s) });
}
export async function subordinateStatement(sub) {
  const s = await findSub(sub);
  const { jwk } = await fedKey(s.did);
  return sign(trustAnchorDid(), 'entity-statement+jwt', { iss: TA_ID(), sub, iat: nowSec(), exp: nowSec() + 86400, jwks: { keys: [jwk] },
    metadata_policy: s.kind === 'issuer' ? { openid_credential_issuer: { credential_issuer: { value: `${config.origin}/issuers/${s.slug}` } } } : undefined });
}
export async function listSubordinates(type) {
  return (await subordinates()).filter((s) => !type || (type === 'openid_credential_issuer' ? s.kind === 'issuer' : type === 'openid_credential_verifier' ? s.kind === 'verifier' : true)).map((s) => s.eid);
}
export async function trustMarkStatus(trustMark) {
  try {
    const p = parseJwt(trustMark);
    const s = await findSub(p.payload.sub);
    const still = (await trustMarksFor(s)).length > 0;
    return { active: still && p.payload.iss === TA_ID() && (p.payload.exp || 0) > nowSec() };
  } catch { return { active: false }; }
}

/**
 * Build and check the trust chain [entity config, TA statement about it, TA config].
 * Works for any entity whose configuration is reachable over HTTP (here or elsewhere).
 */
export async function verifyTrustChain(eid, { anchor = TA_ID() } = {}) {
  const ecUrl = (id) => `${id.replace(/\/+$/, '')}/.well-known/openid-federation`;
  const fetchJwt = async (u) => { const r = await httpRequest(u, { headers: { accept: 'application/entity-statement+jwt' } }); if (r.status !== 200) throw new Error(`${u} returned ${r.status}`); return r.text.trim(); };
  const check = (jwt, keys) => { const p = parseJwt(jwt); const k = keys.find((x) => x.kid === p.header.kid); if (!k || !verifyJwtSignature(p, k)) throw new Error(`signature of ${p.payload.iss} about ${p.payload.sub}`); if ((p.payload.exp || 0) < nowSec()) throw new Error('statement expired'); return p.payload; };
  const steps = [];
  try {
    const ecJwt = await fetchJwt(ecUrl(eid));
    const ec = parseJwt(ecJwt).payload;
    check(ecJwt, ec.jwks.keys); steps.push(`${eid}: entity configuration is self-signed`);
    if (!(ec.authority_hints || []).includes(anchor)) throw new Error('entity does not name this trust anchor');
    const taJwt = await fetchJwt(ecUrl(anchor));
    const ta = check(taJwt, parseJwt(taJwt).payload.jwks.keys);
    const pinned = config.federationAnchorKeys;
    if (pinned.length && !ta.jwks.keys.some((k) => pinned.includes(k.kid))) throw new Error('trust anchor key is not the pinned key');
    steps.push(`${anchor}: trust anchor configuration verified`);
    const ssJwt = await fetchJwt(`${ta.metadata.federation_entity.federation_fetch_endpoint}?sub=${encodeURIComponent(eid)}`);
    const ss = check(ssJwt, ta.jwks.keys);
    if (ss.sub !== eid) throw new Error('subordinate statement is about someone else');
    if (!ss.jwks.keys.some((k) => ec.jwks.keys.some((e) => e.kid === k.kid))) throw new Error('trust anchor vouches for different keys');
    steps.push('trust anchor vouches for the entity\'s keys');
    const marks = [];
    for (const m of ec.trust_marks || []) { try { const mp = check(m.trust_mark, ta.jwks.keys); if (mp.sub === eid) marks.push(mp.trust_mark_type); } catch { /* ignore bad mark */ } }
    return { ok: true, entity: eid, anchor, steps, metadata: ec.metadata, trustMarks: marks };
  } catch (e) {
    return { ok: false, entity: eid, anchor, steps, detail: e.message };
  }
}

export async function resolveEntity(sub, anchor = TA_ID()) {
  const chain = await verifyTrustChain(sub, { anchor });
  if (!chain.ok) throw bad(`Trust chain could not be built: ${chain.detail}`, 'invalid_trust_chain');
  return sign(trustAnchorDid(), 'resolve-response+jwt', { iss: TA_ID(), sub, iat: nowSec(), exp: nowSec() + 3600, metadata: chain.metadata, trust_marks: chain.trustMarks.map((t) => ({ trust_mark_type: t })),
    trust_chain: [await entityConfiguration(sub), await subordinateStatement(sub), await entityConfiguration(TA_ID())] });
}

// ---------------------------------------------------------------- 3. DID Configuration (Linked Domains)
export async function didConfiguration() {
  const dids = [
    ...(await db.query('select did from issuers')).map((r) => r.did),
    ...(await db.query('select did from verifiers')).map((r) => r.did),
    `${config.didBase}:btn-registry`, `${config.didBase}:wallet-provider`, trustAnchorDid(),
  ];
  const linked = [];
  for (const did of dids) {
    if (!(await db.one('select 1 as x from keys where did_url=$1', [`${did}#key-1`]))) continue;
    const signer = await getSigner(`${did}#key-1`);
    const now = new Date();
    const exp = new Date(now.getTime() + 365 * 86400000);
    linked.push(signer.signJwt({ typ: 'JWT' }, {
      iss: did, sub: did, nbf: Math.floor(now / 1000), exp: Math.floor(exp / 1000),
      vc: { '@context': ['https://www.w3.org/2018/credentials/v1', 'https://identity.foundation/.well-known/did-configuration/v1'], issuer: did, issuanceDate: now.toISOString(), expirationDate: exp.toISOString(),
        type: ['VerifiableCredential', 'DomainLinkageCredential'], credentialSubject: { id: did, origin: config.origin } },
    }));
  }
  return { '@context': 'https://identity.foundation/.well-known/did-configuration/v1', linked_dids: linked };
}
// Is this DID linked to the web origin it claims (LinkedDomains service + DID Configuration)?
export async function checkLinkedDomain(did) {
  try {
    const { resolveDid } = await import('../lib/did.js');
    const doc = await resolveDid(did);
    const svc = (doc.service || []).find((s) => s.type === 'LinkedDomains');
    if (!svc) return { linked: false, detail: 'No LinkedDomains service' };
    const origin = [].concat(svc.serviceEndpoint?.origins || svc.serviceEndpoint)[0];
    const cfg = await getJson(`${origin.replace(/\/+$/, '')}/.well-known/did-configuration.json`);
    for (const jwt of cfg.linked_dids || []) {
      const p = parseJwt(jwt);
      if (p.payload.iss !== did || p.payload.vc?.credentialSubject?.origin !== origin) continue;
      const { publicJwk } = await resolveKey(p.header.kid);
      if (verifyJwtSignature(p, publicJwk) && (p.payload.exp || 0) > nowSec()) return { linked: true, origin, detail: `Linked to ${origin}` };
    }
    return { linked: false, detail: `${origin} does not list this DID` };
  } catch (e) { return { linked: false, detail: e.message }; }
}
