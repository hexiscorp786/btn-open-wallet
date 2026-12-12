import { vctFor, dcOut } from '../lib/vct.js';
import crypto from 'node:crypto';
import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, notFound, randomToken, sha256b64u, nowSec, iso } from '../lib/util.js';
import { createKey, getSigner, didDocument, fullDidDocument, ensureKey, getPublicJwk, listKeys } from '../lib/keystore.js';
import { issuerDid, resolveKey, didJwkFromJwk } from '../lib/did.js';
import { FORMATS, addProof, addProofRdfc, tslEncode, LDP_SUITES, anchorDigest, anchorMessage } from '../lib/formats.js';
import { pqEnabled, pqSignDetached } from '../lib/pq.js';
import { ED25519_2020_URL } from '../lib/contexts.js';
import { issueMdoc, doctypeFor, MDOC_NS } from '../lib/mdoc.js';
import { leafFor, testCa } from '../lib/x509.js';
import { verifyDpop, checkClientAttestation, pkceS256 } from './oauth.js';
import { publishAnchor } from './untp.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { issueSdJwt, issueDcSdJwt } from '../lib/sdjwt.js';
import { newBits, setBit, getBit, encodeList, decodeList } from '../lib/statuslist.js';
import { getType, validateSubject, extractRefs, applyFixedValues } from './credentialTypes.js';
import { addTrust } from './trust.js';
import { audit } from './audit.js';
import { emit, docKeyFor } from './btnEvents.js';
import { issuanceEventType, valueBand } from './btnEventTypes.js';

// ----------------------------------------------------------------------------
// ISSUER TEST KIT. In a real deployment issuers are other organisations
// (DGFT, GSTN, Customs, banks). This kit lets you rehearse the whole flow.
// ----------------------------------------------------------------------------
const GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
export const issuerBase = (slug) => `${config.origin}/issuers/${slug}`;

export async function createIssuer({ name, slug, description = '', trustFor = [] }, actor = 'admin') {
  slug = String(slug || '').toLowerCase().trim();
  if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(slug)) throw bad('Short name must be lowercase letters, digits and dashes', 'bad_slug');
  if (!name?.trim()) throw bad('Enter the issuer name', 'bad_name');
  if (await db.one('select 1 as x from issuers where slug=$1', [slug])) throw bad('An issuer with this short name already exists', 'slug_taken');
  const id = uuid();
  const did = issuerDid(slug);
  await db.tx(async (t) => {
    await t.query('insert into issuers(id,slug,name,description,did) values($1,$2,$3,$4,$5)', [id, slug, name.trim(), description, did]);
    await createKey('issuer', id, did, t);
    for (const purpose of ['revocation', 'suspension']) {
      await t.query('insert into status_lists(id,issuer_id,purpose,bits) values($1,$2,$3,$4)', [uuid(), id, purpose, newBits().toString('base64')]);
    }
  });
  for (const type of trustFor) await addTrust({ issuerDid: did, issuerName: name.trim(), credentialType: type, note: 'Added when the test issuer was created' });
  await audit({ actor, action: 'issuer.created', target: did, detail: { name, trustFor } });
  return getIssuer(id);
}
export const getIssuer = (id) => db.one('select * from issuers where id=$1', [id]);
export const getIssuerBySlug = (slug) => db.one('select * from issuers where slug=$1', [slug]);
export const listIssuers = () => db.query('select * from issuers order by created_at');

export async function issuerDidDoc(slug) {
  const i = await getIssuerBySlug(slug);
  if (!i) return null;
  const doc = await fullDidDocument(i.did);
  return { ...doc, service: [{ id: `${i.did}#linked-domain`, type: 'LinkedDomains', serviceEndpoint: { origins: [config.origin] } }, { id: `${i.did}#oid4vci`, type: 'OID4VCI', serviceEndpoint: `${config.origin}/issuers/${slug}` }] };
}

// ---------------- formats and configuration ids ----------------
// Each credential type is offered in several formats. Configuration id: "<Type>" (vc+sd-jwt, the default) or "<Type>.<format>".
export const VCT = (type) => vctFor(type);
const configId = (type, format) => (format === 'vc+sd-jwt' ? type : `${type}.${format}`);
export function parseConfigId(id) {
  const [type, ...rest] = String(id).split('.');
  const format = rest.join('.') || 'vc+sd-jwt';
  if (!FORMATS.includes(format)) throw bad(`unsupported_credential_configuration: ${id}`, 'unsupported_credential_configuration');
  return { type, format };
}
const contextUrl = () => `${config.origin}/contexts/btn/v1`;

export async function issuerMetadata(slug) {
  const i = await getIssuerBySlug(slug);
  if (!i) return null;
  const base = issuerBase(slug);
  const types = await db.query('select type, display_name, sd_claims, subject_schema from credential_types where active');
  const confs = {};
  for (const t of types) {
    const display = [{ name: t.display_name, locale: 'en' }];
    const claims = Object.keys(t.subject_schema?.properties || {}).filter((k) => k !== 'id').map((k) => ({ path: [k], display: [{ name: k, locale: 'en' }] }));
    const proof = { jwt: { proof_signing_alg_values_supported: ['EdDSA', 'ES256'] } };
    confs[t.type] = { format: 'vc+sd-jwt', scope: t.type, credential_definition: { type: ['VerifiableCredential', t.type] }, cryptographic_binding_methods_supported: ['did:web', 'did:key', 'did:jwk'], credential_signing_alg_values_supported: ['EdDSA'], proof_types_supported: proof, display, credential_metadata: { display, claims } };
    confs[configId(t.type, 'dc+sd-jwt')] = { format: 'dc+sd-jwt', scope: `${t.type}.dc`, vct: VCT(t.type), cryptographic_binding_methods_supported: ['jwk', 'did:web', 'did:key', 'did:jwk'], credential_signing_alg_values_supported: ['ES256'], proof_types_supported: proof, display, credential_metadata: { display, claims } };
    confs[configId(t.type, 'jwt_vc_json')] = { format: 'jwt_vc_json', scope: `${t.type}.jwt`, credential_definition: { type: ['VerifiableCredential', t.type] }, cryptographic_binding_methods_supported: ['did:web', 'did:key', 'did:jwk'], credential_signing_alg_values_supported: ['EdDSA'], proof_types_supported: proof, display, credential_metadata: { display, claims } };
    confs[configId(t.type, 'mso_mdoc')] = { format: 'mso_mdoc', scope: `${t.type}.mdoc`, doctype: doctypeFor(t.type), cryptographic_binding_methods_supported: ['cose_key'], credential_signing_alg_values_supported: [-7],
      proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } }, display, credential_metadata: { display, claims: claims.map((c) => ({ ...c, path: [MDOC_NS, c.path[0]] })) } };
    confs[configId(t.type, 'ldp_vc')] = { format: 'ldp_vc', scope: `${t.type}.ldp`, credential_definition: { '@context': ['https://www.w3.org/ns/credentials/v2', contextUrl()], type: ['VerifiableCredential', t.type] }, cryptographic_binding_methods_supported: ['did:web', 'did:key'], credential_signing_alg_values_supported: ['eddsa-jcs-2022', 'eddsa-rdfc-2022', 'Ed25519Signature2020', ...(config.pqHybrid ? ['mldsa44-jcs-2024'] : [])], proof_types_supported: proof, display, credential_metadata: { display, claims } };
  }
  return {
    credential_issuer: base, issuer_did: i.did, authorization_servers: [base], display: [{ name: i.name, locale: 'en' }],
    credential_endpoint: `${base}/credential`, nonce_endpoint: `${base}/nonce`, deferred_credential_endpoint: `${base}/deferred_credential`, notification_endpoint: `${base}/notification`,
    batch_credential_issuance: { batch_size: 10 }, reissue_endpoint: `${base}/reissue`,
    // legacy fields for older wallets
    token_endpoint: `${base}/token`,
    credential_configurations_supported: confs,
  };
}
// RFC 8414 authorization server metadata
export async function authServerMetadata(slug) {
  const i = await getIssuerBySlug(slug);
  if (!i) return null;
  const base = issuerBase(slug);
  return {
    issuer: base, authorization_endpoint: `${base}/authorize`, token_endpoint: `${base}/token`, pushed_authorization_request_endpoint: `${base}/par`,
    require_pushed_authorization_requests: true, response_types_supported: ['code'], grant_types_supported: ['authorization_code', GRANT],
    code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: ['none', 'attest_jwt_client_auth'],
    dpop_signing_alg_values_supported: ['ES256', 'EdDSA'], 'pre-authorized_grant_anonymous_access_supported': true,
    client_attestation_signing_alg_values_supported: ['EdDSA', 'ES256'], client_attestation_pop_signing_alg_values_supported: ['ES256'],
  };
}
// JWT VC Issuer Metadata (for SD-JWT VC verifiers that look keys up by iss URL)
export async function jwtVcIssuerMetadata(slug) {
  const i = await getIssuerBySlug(slug);
  if (!i) return null;
  const keys = await listKeys(i.did);
  return { issuer: issuerBase(slug), jwks: { keys: keys.filter((k) => k.public_jwk.kty !== 'AKP').map((k) => ({ ...k.public_jwk, kid: k.did_url })) } };
}
// SD-JWT VC Type Metadata (vct = urn:btn:vct:<Type>, or the ecosystem's own vct for borrowed types)
export async function typeMetadata(type) {
  const t = await getType(type);
  if (!t) return null;
  return { vct: VCT(type), name: t.display_name, description: t.description || '', display: [{ locale: 'en', name: t.display_name }],
    claims: Object.keys(t.subject_schema?.properties || {}).filter((k) => k !== 'id').map((k) => ({ path: [k], display: [{ locale: 'en', label: k }], sd: (t.sd_claims || []).includes(k) ? 'allowed' : 'never' })),
    schema: t.subject_schema };
}

// ---------------- status lists ----------------
async function loadList(t, issuerId, purpose) {
  return t.one('select * from status_lists where issuer_id=$1 and purpose=$2', [issuerId, purpose]);
}
export async function statusListToken(slug, purpose) {
  const i = await getIssuerBySlug(slug);
  if (!i || !['revocation', 'suspension'].includes(purpose)) return null;
  const l = await loadList(db, i.id, purpose);
  const signer = await getSigner(`${i.did}#key-1`);
  const url = `${issuerBase(slug)}/status/${purpose}`;
  const now = new Date();
  return signer.signJwt({ typ: 'vc+jwt' }, {
    '@context': ['https://www.w3.org/ns/credentials/v2'], id: url, type: ['VerifiableCredential', 'BitstringStatusListCredential'],
    issuer: i.did, iss: i.did, iat: nowSec(), validFrom: now.toISOString(), validUntil: new Date(now.getTime() + 3600000).toISOString(),
    credentialSubject: { id: `${url}#list`, type: 'BitstringStatusList', statusPurpose: purpose, encodedList: encodeList(Buffer.from(l.bits, 'base64')) },
  });
}
// IETF Token Status List (2 bits) built from the same revocation and suspension data
export async function tokenStatusList(slug) {
  const i = await getIssuerBySlug(slug);
  if (!i) return null;
  const rev = Buffer.from((await loadList(db, i.id, 'revocation')).bits, 'base64');
  const sus = Buffer.from((await loadList(db, i.id, 'suspension')).bits, 'base64');
  const statuses = Array.from({ length: config.statusListSize }, (_, k) => (getBit(rev, k) ? 1 : getBit(sus, k) ? 2 : 0));
  const signer = await getSigner(await ensureKey(i.did, 'ES256', 'issuer', i.id));
  const x5c = await issuerX5c(i);
  const uri = `${issuerBase(slug)}/token-status`;
  return signer.signJwt({ typ: 'statuslist+jwt', x5c }, { iss: i.did, sub: uri, iat: nowSec(), exp: nowSec() + 3600, ttl: 300, status_list: { bits: 2, lst: tslEncode(statuses) } }, { kid: false });
}
// Status list positions are random, not sequential, so a position says nothing about when or to whom a credential
// was issued and cannot be used to link or count a holder's credentials (W3C Bitstring Status List privacy guidance).
async function randomIndex(t, issuerId) {
  for (let i = 0; i < 50; i++) {
    const idx = crypto.randomInt(config.statusListSize);
    if (!(await t.one('select 1 as x from issued_credentials where issuer_id=$1 and status_index=$2', [issuerId, idx]))) return idx;
  }
  throw bad('Could not find a free status list position', 'list_full');
}

async function flip(issuerId, purpose, index, on) {
  await db.tx(async (t) => {
    const l = await t.one('select * from status_lists where issuer_id=$1 and purpose=$2 for update', [issuerId, purpose]);
    const bits = setBit(Buffer.from(l.bits, 'base64'), index, on);
    await t.query('update status_lists set bits=$2, updated_at=now() where id=$1', [l.id, bits.toString('base64')]);
  });
}
// The issuer's P-256 key, certified by the (test) CA: header x5c = [leaf, CA]
export async function issuerX5c(i) {
  const kid = await ensureKey(i.did, 'ES256', 'issuer', i.id);
  const pub = await getPublicJwk(kid);
  const leaf = await leafFor(`issuer:${i.slug}`, pub, { dns: config.hostname, uri: issuerBase(i.slug), cn: i.name });
  return [leaf, (await testCa()).der];
}

// ---------------- offers (OpenID4VCI: pre-authorised code and authorization code) ----------------
export async function createOffer(issuerId, { type, claims, supersedesJti, validityDays, movesJti, newHolder, moveNonce, ttlMinutes, formats, txCode, deferredSeconds, ldpSuite }, actor = 'admin') {
  if (ldpSuite && !LDP_SUITES.includes(ldpSuite)) throw bad(`ldpSuite must be one of ${LDP_SUITES.join(', ')}`, 'bad_option');
  const issuer = await getIssuer(issuerId);
  if (!issuer) throw notFound('Issuer not found');
  const typeRow = await getType(type);
  if (!typeRow) throw bad('Unknown credential type', 'unknown_type');
  const fmts = [...new Set([].concat(formats || [config.defaultFormat]).filter(Boolean))];
  if (!fmts.length || fmts.some((f) => !FORMATS.includes(f))) throw bad(`Formats must be from: ${FORMATS.join(', ')}`, 'bad_format');
  claims = { ...claims };
  delete claims.id;
  if (supersedesJti) {
    const old = await db.one('select * from issued_credentials where jti=$1 and issuer_id=$2', [supersedesJti, issuerId]);
    if (!old) throw bad('The credential to replace was not issued by this issuer', 'bad_supersedes');
    if (!typeRow.versioned) throw bad(`${typeRow.display_name} is not a versioned type; issue a credit or debit note instead`, 'not_versioned');
    if (old.type !== type) throw bad('The new version must be the same credential type', 'bad_supersedes');
    claims.version = Number(old.claims.version || 1) + 1;
    claims.supersedes = supersedesJti;
  } else if (typeRow.versioned) claims.version = Number(claims.version || 1);
  claims = applyFixedValues(typeRow, claims);
  const v = validateSubject(typeRow, claims);
  if (!v.ok) throw bad(`Details are not valid: ${v.errors.join('; ')}`, 'schema_failed', { errors: v.errors });
  let pin = null;
  if (txCode === true) pin = String(Math.floor(100000 + Math.random() * 900000));
  else if (txCode) { pin = String(txCode); if (!/^\d{4,8}$/.test(pin)) throw bad('The PIN must be 4 to 8 digits', 'bad_tx_code'); }

  const code = randomToken(24);
  const id = uuid();
  const issuerState = randomToken(24);
  await db.query(
    `insert into credential_offers(id,issuer_id,type,claims,supersedes_jti,code_hash,expires_at,moves_jti,new_holder,move_nonce,formats,tx_code_hash,issuer_state,deferred_seconds)
     values($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14)`,
    [id, issuerId, type, j({ ...claims, __validityDays: validityDays || null, ...(ldpSuite ? { __ldpSuite: ldpSuite } : {}) }), supersedesJti || null, sha256b64u(code), new Date(Date.now() + (ttlMinutes || 24 * 60) * 60000),
      movesJti || null, newHolder || null, moveNonce || null, j(fmts), pin ? sha256b64u(pin) : null, issuerState, deferredSeconds ? Number(deferredSeconds) : null]);
  const offerUri = `${issuerBase(issuer.slug)}/offers/${id}?c=${code}`;
  await audit({ actor, action: 'offer.created', target: id, detail: { issuer: issuer.did, type, formats: fmts, pin: !!pin } });
  const q = `credential_offer_uri=${encodeURIComponent(offerUri)}`;
  return { id, offerUri, deepLink: `openid-credential-offer://?${q}`, walletLink: `${config.origin}/#/receive?offer=${encodeURIComponent(offerUri)}`,
    links: { openid: `openid-credential-offer://?${q}`, haip: `haip-vci://?${q}`, eudi: `eudi-openid4ci://?${q}`, btnWebWallet: `${config.origin}/wallet/credential_offer?${q}` },
    expiresAt: iso(Date.now() + (ttlMinutes || 24 * 60) * 60000), formats: fmts, ...(pin ? { txCode: pin } : {}) };
}

export async function offerObject(slug, id, code) {
  const i = await getIssuerBySlug(slug);
  const o = i && (await db.one('select * from credential_offers where id=$1 and issuer_id=$2', [id, i.id]));
  if (!o || o.code_hash !== sha256b64u(String(code || '')) || o.redeemed_at || new Date(o.expires_at) < new Date()) return null;
  return {
    credential_issuer: issuerBase(slug), credential_configuration_ids: o.formats.map((f) => configId(o.type, f)),
    grants: {
      [GRANT]: { 'pre-authorized_code': code, ...(o.tx_code_hash ? { tx_code: { input_mode: 'numeric', length: 6, description: 'Enter the PIN the issuer gave you' } } : {}) },
      authorization_code: { issuer_state: o.issuer_state, authorization_server: issuerBase(slug) },
    },
  };
}

// ---------------- authorization code flow: PAR -> authorize -> token ----------------
export async function parEndpoint(slug, body, headers) {
  const i = await getIssuerBySlug(slug);
  if (!i) throw notFound('Issuer not found');
  if (body.response_type !== 'code') throw bad('unsupported_response_type', 'unsupported_response_type');
  if (!body.client_id || !body.redirect_uri) throw bad('invalid_request: client_id and redirect_uri are required', 'invalid_request');
  if (body.code_challenge_method !== 'S256' || !/^[A-Za-z0-9_-]{43,128}$/.test(body.code_challenge || '')) throw bad('invalid_request: PKCE S256 code_challenge required', 'invalid_request');
  if (!body.issuer_state) throw bad('invalid_request: this test issuer starts from an offer (issuer_state)', 'invalid_request');
  const att = await checkClientAttestation(headers, { aud: issuerBase(slug), clientId: body.client_id });
  if (config.requireWalletAttestation && !att.attested) throw bad('invalid_client: wallet attestation required', 'invalid_client');
  const requestUri = `urn:ietf:params:oauth:request_uri:${randomToken(24)}`;
  await db.query('insert into oauth_par(request_uri,issuer_id,client_id,params,client_attested,expires_at) values($1,$2,$3,$4::jsonb,$5,$6)',
    [requestUri, i.id, body.client_id, j(body), att.attested, new Date(Date.now() + 90000)]);
  return { request_uri: requestUri, expires_in: 90 };
}

// The user would normally sign in here (e.g. DGFT login). In the test kit, holding the offer's issuer_state is the authentication.
export async function authorizeEndpoint(slug, q) {
  const i = await getIssuerBySlug(slug);
  if (!i) throw notFound('Issuer not found');
  const par = await db.one('update oauth_par set used_at=now() where request_uri=$1 and issuer_id=$2 and used_at is null and expires_at > now() returning *', [q.request_uri, i.id]);
  if (!par || par.client_id !== q.client_id) throw bad('invalid_request: unknown or used request_uri', 'invalid_request');
  const p = par.params;
  const offer = await db.one('select * from credential_offers where issuer_state=$1 and issuer_id=$2', [p.issuer_state, i.id]);
  if (!offer || offer.redeemed_at || new Date(offer.expires_at) < new Date()) return { redirect: `${p.redirect_uri}?error=access_denied&state=${encodeURIComponent(p.state || '')}` };
  const code = randomToken(32);
  await db.query('insert into oauth_codes(code_hash,issuer_id,offer_id,client_id,redirect_uri,code_challenge,client_attested,expires_at) values($1,$2,$3,$4,$5,$6,$7,$8)',
    [sha256b64u(code), i.id, offer.id, par.client_id, p.redirect_uri, p.code_challenge, par.client_attested, new Date(Date.now() + 120000)]);
  return { redirect: `${p.redirect_uri}?code=${code}&state=${encodeURIComponent(p.state || '')}&iss=${encodeURIComponent(issuerBase(slug))}` };
}

export async function tokenEndpoint(slug, body, headers = {}) {
  const i = await getIssuerBySlug(slug);
  if (!i) throw notFound('Issuer not found');
  const base = issuerBase(slug);
  let offer;
  let clientId = body.client_id || null;
  let attested = false;
  if (body.grant_type === GRANT) {
    if (!body['pre-authorized_code']) throw bad('invalid_request', 'invalid_request');
    offer = await db.one('select * from credential_offers where code_hash=$1 and issuer_id=$2', [sha256b64u(body['pre-authorized_code']), i.id]);
    if (!offer || offer.redeemed_at || new Date(offer.expires_at) < new Date()) throw bad('invalid_grant', 'invalid_grant');
    if (offer.tx_code_hash && sha256b64u(String(body.tx_code || '')) !== offer.tx_code_hash) throw bad('invalid_grant: wrong or missing PIN (tx_code)', 'invalid_grant');
    attested = (await checkClientAttestation(headers, { aud: base, clientId })).attested;
  } else if (body.grant_type === 'authorization_code') {
    const c = await db.one('update oauth_codes set used_at=now() where code_hash=$1 and issuer_id=$2 and used_at is null and expires_at > now() returning *', [sha256b64u(String(body.code || '')), i.id]);
    if (!c) throw bad('invalid_grant: unknown, used or expired code', 'invalid_grant');
    if (c.redirect_uri !== body.redirect_uri || (body.client_id && c.client_id !== body.client_id)) throw bad('invalid_grant: redirect_uri or client_id mismatch', 'invalid_grant');
    if (!body.code_verifier || pkceS256(body.code_verifier) !== c.code_challenge) throw bad('invalid_grant: PKCE verification failed', 'invalid_grant');
    offer = await db.one('select * from credential_offers where id=$1', [c.offer_id]);
    clientId = c.client_id;
    attested = c.client_attested;
  } else throw bad('unsupported_grant_type', 'unsupported_grant_type');
  if (config.requireWalletAttestation && !attested) throw bad('invalid_client: wallet attestation required', 'invalid_client');

  let jkt = null;
  if (headers.dpop) jkt = await verifyDpop(headers.dpop, { htm: 'POST', htu: `${base}/token` });
  const access = randomToken(32);
  const cNonce = randomToken(16);
  await db.query('insert into issuance_sessions(id,offer_id,token_hash,c_nonce,expires_at,dpop_jkt,client_id,client_attested) values($1,$2,$3,$4,$5,$6,$7,$8)',
    [uuid(), offer.id, sha256b64u(access), cNonce, new Date(Date.now() + 10 * 60000), jkt, clientId, attested]);
  return { access_token: access, token_type: jkt ? 'DPoP' : 'Bearer', expires_in: 600, c_nonce: cNonce, c_nonce_expires_in: 600,
    authorization_details: [{ type: 'openid_credential', credential_configuration_id: configId(offer.type, offer.formats[0]), credential_identifiers: offer.formats.map((f) => configId(offer.type, f)) }] };
}

export async function nonceEndpoint(slug) {
  const i = await getIssuerBySlug(slug);
  if (!i) throw notFound('Issuer not found');
  const n = randomToken(16);
  await db.query('insert into oauth_nonces(nonce,issuer_id,expires_at) values($1,$2,$3)', [n, i.id, new Date(Date.now() + 300000)]);
  return { c_nonce: n };
}

// Access token check for the credential, deferred and notification endpoints (Bearer, or DPoP-bound)
async function session(slug, auth, headers, path) {
  const issuer = await getIssuerBySlug(slug);
  if (!issuer) throw notFound('Issuer not found');
  const [scheme, token] = String(auth || '').split(' ');
  const s = token && (await db.one('select * from issuance_sessions where token_hash=$1', [sha256b64u(token)]));
  if (!s || new Date(s.expires_at) < new Date()) throw bad('invalid_token', 'invalid_token');
  if (s.dpop_jkt) {
    if (scheme !== 'DPoP') throw bad('invalid_token: this token is DPoP-bound', 'invalid_token');
    await verifyDpop(headers.dpop, { htm: 'POST', htu: `${issuerBase(slug)}/${path}`, accessToken: token, expectJkt: s.dpop_jkt });
  } else if (scheme !== 'Bearer') throw bad('invalid_token', 'invalid_token');
  const offer = await db.one('select * from credential_offers where id=$1 and issuer_id=$2', [s.offer_id, issuer.id]);
  if (!offer) throw bad('invalid_token', 'invalid_token');
  return { issuer, s, offer };
}

async function checkProof(slug, s, proofJwt) {
  let proof;
  try { proof = parseJwt(proofJwt); } catch { throw bad('invalid_proof', 'invalid_proof'); }
  if (proof.header.typ !== 'openid4vci-proof+jwt') throw bad('invalid_proof: wrong type', 'invalid_proof');
  let pub; let holderDid = null; let kid = proof.header.kid || null;
  if (kid) {
    try { pub = (await resolveKey(kid)).publicJwk; } catch (e) { throw bad(`invalid_proof: cannot resolve holder key (${e.message})`, 'invalid_proof'); }
    holderDid = kid.split('#')[0];
  } else if (proof.header.jwk && !proof.header.jwk.d) { pub = proof.header.jwk; holderDid = didJwkFromJwk(pub); kid = `${holderDid}#0`; }
  else throw bad('invalid_proof: kid or jwk required', 'invalid_proof');
  if (!verifyJwtSignature(proof, pub)) throw bad('invalid_proof: signature', 'invalid_proof');
  if (proof.payload.aud !== issuerBase(slug) || Math.abs(nowSec() - (proof.payload.iat || 0)) > 600) throw bad('invalid_proof: audience or time', 'invalid_proof');
  return { pub, kid, holderDid, nonce: proof.payload.nonce };
}

export async function credentialEndpoint(slug, auth, body, headers = {}) {
  const { issuer, s, offer } = await session(slug, auth, headers, 'credential');
  const reqId = body.credential_configuration_id || body.credential_identifier || configId(offer.type, offer.formats[0]);
  const { type, format } = parseConfigId(reqId);
  if (type !== offer.type || !offer.formats.includes(format)) throw bad('unsupported_credential_configuration: not offered', 'unsupported_credential_configuration');
  const jwts = body.proofs?.jwt || (body.proof?.jwt ? [body.proof.jwt] : []);
  if (!jwts.length) throw bad('invalid_proof: holder proof of possession required', 'invalid_proof');
  if (jwts.length > 10) throw bad('invalid_request: batch size is at most 10', 'invalid_request');
  const holders = [];
  for (const p of jwts) holders.push(await checkProof(slug, s, p));
  // one fresh nonce for the whole request (all proofs of a batch carry the same c_nonce); used once
  const nonces = new Set(holders.map((h) => h.nonce));
  const n = holders[0].nonce;
  const okNonce = nonces.size === 1 && n && (n === s.c_nonce || (await db.one('delete from oauth_nonces where nonce=$1 and issuer_id=$2 and expires_at > now() returning nonce', [n, issuer.id])));
  if (!okNonce) throw bad('invalid_nonce: get a fresh c_nonce from the nonce endpoint', 'invalid_nonce');
  if (n === s.c_nonce) await db.query('update issuance_sessions set c_nonce=$2 where id=$1', [s.id, randomToken(16)]);
  if (new Set(holders.map((h) => h.holderDid)).size > 1 && !['dc+sd-jwt', 'mso_mdoc'].includes(format)) throw bad('invalid_proof: all proofs must be from the same holder', 'invalid_proof');

  if (offer.deferred_seconds) {
    const tx = randomToken(20);
    const claimed = await db.one('update credential_offers set redeemed_at=now() where id=$1 and redeemed_at is null returning id', [offer.id]);
    if (!claimed) throw bad('invalid_grant: offer already used', 'invalid_grant');
    await db.query('insert into deferred_issuance(transaction_id,issuer_id,session_id,request,ready_at) values($1,$2,$3,$4::jsonb,$5)',
      [tx, issuer.id, s.id, j({ format, holders }), new Date(Date.now() + offer.deferred_seconds * 1000)]);
    return { status: 202, body: { transaction_id: tx, interval: Math.max(1, Math.min(offer.deferred_seconds, 5)) } };
  }
  return { status: 200, body: await issueNow(issuer, slug, offer, format, holders, { claim: true }) };
}

export async function deferredEndpoint(slug, auth, body, headers = {}) {
  const { issuer, offer } = await session(slug, auth, headers, 'deferred_credential');
  const d = await db.one('select * from deferred_issuance where transaction_id=$1 and issuer_id=$2', [String(body.transaction_id || ''), issuer.id]);
  if (!d || d.done_at) throw bad('invalid_transaction_id', 'invalid_transaction_id');
  if (new Date(d.ready_at) > new Date()) return { status: 202, body: { transaction_id: d.transaction_id, interval: 2 } };
  const done = await db.one('update deferred_issuance set done_at=now() where transaction_id=$1 and done_at is null returning transaction_id', [d.transaction_id]);
  if (!done) throw bad('invalid_transaction_id', 'invalid_transaction_id');
  return { status: 200, body: await issueNow(issuer, slug, offer, d.request.format, d.request.holders, { claim: false }) };
}

export async function notificationEndpoint(slug, auth, body, headers = {}) {
  const { issuer } = await session(slug, auth, headers, 'notification');
  if (!['credential_accepted', 'credential_failure', 'credential_deleted'].includes(body.event)) throw bad('invalid_notification_request', 'invalid_notification_request');
  const r = await db.one('update issued_credentials set notified=$3, updated_at=now() where notification_id=$1 and issuer_id=$2 returning jti', [String(body.notification_id || ''), issuer.id, body.event]);
  if (!r) throw bad('invalid_notification_id', 'invalid_notification_id');
  await audit({ actor: issuer.did, action: `wallet.${body.event}`, target: r.jti, detail: { description: body.event_description || null } });
  return { status: 204 };
}

async function issueNow(issuer, slug, offer, format, holders, { claim }) {
  const holderDid = holders[0].holderDid;
  // a "move" offer may only be collected by the wallet the holder named (when they named one)
  if (offer.new_holder && holderDid !== offer.new_holder && !holderDid.startsWith(`${offer.new_holder}:users:`)) throw bad('invalid_proof: this offer was created for a different wallet', 'invalid_proof');
  if (offer.moves_jti) {
    const old = await db.one('select status from issued_credentials where jti=$1 and issuer_id=$2', [offer.moves_jti, issuer.id]);
    if (!old || old.status !== 'active') throw bad('invalid_grant: the credential being moved is no longer active', 'invalid_grant');
  }
  if (claim) {
    const claimed = await db.one('update credential_offers set redeemed_at=now() where id=$1 and redeemed_at is null returning id', [offer.id]);
    if (!claimed) throw bad('invalid_grant: offer already used', 'invalid_grant');
  }
  const typeRow = await getType(offer.type);
  const { __validityDays, __ldpSuite, ...claims } = offer.claims;
  const subject = { id: holderDid, ...claims };
  const days = Number(__validityDays) || typeRow.default_validity_days;
  const now = new Date();
  const until = new Date(now.getTime() + days * 86400000);
  const jti = `urn:uuid:${uuid()}`;
  const credId = uuid();
  let statusIndex;
  await db.tx(async (t) => {
    const l = await t.one("select * from status_lists where issuer_id=$1 and purpose='revocation' for update", [issuer.id]);
    if (l.next_index >= config.statusListSize * 0.9) throw bad('Status list is full', 'list_full');
    statusIndex = await randomIndex(t, issuer.id);
    await t.query('update status_lists set next_index=next_index+1 where issuer_id=$1', [issuer.id]);
  });
  const base = issuerBase(slug);
  const statusEntries = [
    { id: `${base}/status/revocation#${statusIndex}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(statusIndex), statusListCredential: `${base}/status/revocation` },
    { id: `${base}/status/suspension#${statusIndex}`, type: 'BitstringStatusListEntry', statusPurpose: 'suspension', statusListIndex: String(statusIndex), statusListCredential: `${base}/status/suspension` },
    { id: `${base}/registry/${encodeURIComponent(jti)}`, type: 'CredentialRegistryEntry' },
  ];
  const tokens = [];
  for (const h of holders) tokens.push(await buildCredential(format, { issuer, typeRow, subject, jti, now, until, statusIndex, base, statusEntries, holder: h, ldpSuite: __ldpSuite }));

  const refs = {};
  for (const [k, v] of extractRefs(typeRow, subject)) (refs[k] ||= []).push(v);
  const notificationId = randomToken(16);
  await db.query(
    `insert into issued_credentials(id,issuer_id,jti,type,subject_did,claims,status_index,supersedes_jti,refs,format,copies,notification_id,pq_anchor) values($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9::jsonb,$10,$11,$12,$13::jsonb)`,
    [credId, issuer.id, jti, offer.type, holderDid, j(subject), statusIndex, offer.supersedes_jti, j(refs), format, tokens.length, notificationId, j(await makeAnchor(issuer, jti, format, tokens))]);
  if (offer.moves_jti) {
    const old = await db.one('select * from issued_credentials where jti=$1 and issuer_id=$2', [offer.moves_jti, issuer.id]);
    if (old && old.status !== 'revoked') {
      await flip(issuer.id, 'revocation', old.status_index, true);
      await db.query("update issued_credentials set status='revoked', reason='moved to another wallet', updated_at=now() where id=$1", [old.id]);
      await audit({ actor: issuer.did, action: 'credential.moved', target: offer.moves_jti, detail: { newJti: jti, newHolder: holderDid } });
    }
  }
  if (offer.supersedes_jti) await db.query("update issued_credentials set status='superseded', superseded_by_jti=$2, updated_at=now() where jti=$1 and issuer_id=$3", [offer.supersedes_jti, jti, issuer.id]);
  await audit({ actor: issuer.did, action: 'credential.issued', target: jti, detail: { type: offer.type, holder: holderDid, format, copies: tokens.length } });
  await emitIssued(issuer, offer, subject, jti, holderDid);
  if (offer.type === 'DigitalIdentityAnchor') await publishAnchor(issuer, subject, jti).catch((e) => console.error('UNTP anchor not published', e.message));
  return { credentials: tokens.map((c) => ({ credential: c })), credential: tokens[0], format, notification_id: notificationId };
}

// W3C VC API (/vc-api/credentials/issue): sign a credential for a holder DID without an OpenID4VCI exchange.
// The type must be registered and the subject must match its schema; status lists and the BTN registry work as usual.
export async function issueDirect(issuer, { type, subject, format = 'ldp_vc', validityDays, ldpSuite } = {}) {
  if (ldpSuite && !LDP_SUITES.includes(ldpSuite)) throw bad(`cryptosuite must be one of ${LDP_SUITES.join(', ')}`, 'bad_option');
  if (!['ldp_vc', 'jwt_vc_json'].includes(format)) throw bad('VC API issues ldp_vc or jwt_vc_json (use OpenID4VCI for SD-JWT and mdoc, which need a holder key proof)', 'bad_format');
  const typeRow = await getType(type);
  if (!typeRow) throw bad(`Credential type ${type} is not registered`, 'unknown_type');
  if (!String(subject?.id || '').startsWith('did:')) throw bad('credentialSubject.id must be the holder DID', 'bad_subject');
  subject = applyFixedValues(typeRow, subject);
  const v = validateSubject(typeRow, subject);
  if (!v.ok) throw bad(`credentialSubject does not match the ${typeRow.display_name} schema: ${v.errors.join('; ')}`, 'schema_failed');
  const slug = issuer.slug;
  const now = new Date();
  const until = new Date(now.getTime() + (Number(validityDays) || typeRow.default_validity_days) * 86400000);
  const jti = `urn:uuid:${uuid()}`;
  let statusIndex;
  await db.tx(async (t) => {
    const l = await t.one("select * from status_lists where issuer_id=$1 and purpose='revocation' for update", [issuer.id]);
    if (l.next_index >= config.statusListSize * 0.9) throw bad('Status list is full', 'list_full');
    statusIndex = await randomIndex(t, issuer.id);
    await t.query('update status_lists set next_index=next_index+1 where issuer_id=$1', [issuer.id]);
  });
  const base = issuerBase(slug);
  const statusEntries = [
    { id: `${base}/status/revocation#${statusIndex}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(statusIndex), statusListCredential: `${base}/status/revocation` },
    { id: `${base}/status/suspension#${statusIndex}`, type: 'BitstringStatusListEntry', statusPurpose: 'suspension', statusListIndex: String(statusIndex), statusListCredential: `${base}/status/suspension` },
    { id: `${base}/registry/${encodeURIComponent(jti)}`, type: 'CredentialRegistryEntry' },
  ];
  const token = await buildCredential(format, { issuer, typeRow, subject, jti, now, until, statusIndex, base, statusEntries, holder: { holderDid: subject.id }, ldpSuite });
  const refs = {};
  for (const [k, val] of extractRefs(typeRow, subject)) (refs[k] ||= []).push(val);
  await db.query(
    `insert into issued_credentials(id,issuer_id,jti,type,subject_did,claims,status_index,supersedes_jti,refs,format,copies,notification_id,pq_anchor) values($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9::jsonb,$10,$11,$12,$13::jsonb)`,
    [uuid(), issuer.id, jti, type, subject.id, j(subject), statusIndex, null, j(refs), format, 1, null, j(await makeAnchor(issuer, jti, format, [token]))]);
  await audit({ actor: issuer.did, action: 'credential.issued', target: jti, detail: { type, holder: subject.id, format, via: 'vc-api' } });
  await emitIssued(issuer, { type }, subject, jti, subject.id);
  return { jti, credential: token };
}
export async function issuedByJti(jti) { return db.one('select * from issued_credentials where jti=$1', [jti]); }
export async function getIssuerByDid(did) { return db.one('select * from issuers where did=$1', [did]); }

async function buildCredential(format, { issuer, typeRow, subject, jti, now, until, statusIndex, base, statusEntries, holder, ldpSuite = config.ldpSuite }) {
  const disclosable = (typeRow.sd_claims || []).filter((n) => n in subject && n !== 'id');
  const vcBase = {
    type: ['VerifiableCredential', typeRow.type], issuer: issuer.did, validFrom: now.toISOString(), validUntil: until.toISOString(), credentialStatus: statusEntries,
  };
  if (format === 'vc+sd-jwt') {
    const signer = await getSigner(`${issuer.did}#key-1`);
    const payload = { '@context': ['https://www.w3.org/ns/credentials/v2'], ...vcBase, iss: issuer.did, jti, iat: nowSec(), nbf: nowSec(), exp: Math.floor(until.getTime() / 1000), cnf: { kid: holder.kid, jwk: holder.pub } };
    return issueSdJwt({ payload, subject, disclosable, signer }).token;
  }
  if (format === 'dc+sd-jwt') {
    const signer = await getSigner(await ensureKey(issuer.did, 'ES256', 'issuer', issuer.id));
    const { id: _holder, ...rest } = subject; // eslint-disable-line no-unused-vars
    const business = Object.fromEntries(Object.entries(rest).map(([k, v]) => [k, v])); // reserved names are renamed inside issueDcSdJwt
    const vct = VCT(typeRow.type);
    const claims = { ...Object.fromEntries(Object.entries(business).map(([k, v]) => [dcOut(vct, k), v])), iss: issuer.did, vct, jti, iat: nowSec(), nbf: nowSec(), exp: Math.floor(until.getTime() / 1000), cnf: { jwk: holder.pub },
      status: { status_list: { idx: statusIndex, uri: `${base}/token-status` } }, credential_registry: `${base}/registry/${encodeURIComponent(jti)}` };
    return issueDcSdJwt({ claims, disclosable: disclosable.map((n) => dcOut(vct, n)), signer, header: { x5c: await issuerX5c(issuer) } }).token;
  }
  if (format === 'jwt_vc_json') {
    const signer = await getSigner(`${issuer.did}#key-1`);
    return signer.signJwt({ typ: 'vc+jwt', cty: 'vc' }, { '@context': ['https://www.w3.org/ns/credentials/v2', contextUrl()], id: jti, ...vcBase, credentialSubject: subject,
      iss: issuer.did, jti, sub: subject.id, iat: nowSec(), nbf: nowSec(), exp: Math.floor(until.getTime() / 1000) });
  }
  if (format === 'ldp_vc') {
    const suite = ldpSuite || 'eddsa-jcs-2022';
    const ctx = ['https://www.w3.org/ns/credentials/v2', contextUrl(), ...(suite === 'Ed25519Signature2020' ? [ED25519_2020_URL] : [])];
    let doc = { '@context': ctx, id: jti, ...vcBase, credentialSubject: subject };
    const ed = await getSigner(`${issuer.did}#key-1`);
    doc = suite === 'eddsa-jcs-2022' ? addProof(doc, ed) : await addProofRdfc(doc, ed, { suite });
    if (config.pqHybrid && suite === 'eddsa-jcs-2022') doc = addProof(doc, await getSigner(await ensureKey(issuer.did, 'ML-DSA-44', 'issuer', issuer.id)));
    return doc;
  }
  if (format === 'mso_mdoc') {
    if (holder.pub?.kty !== 'EC' || holder.pub?.crv !== 'P-256') throw bad('invalid_proof: an mdoc needs a P-256 device key', 'invalid_proof');
    const signer = await getSigner(await ensureKey(issuer.did, 'ES256', 'issuer', issuer.id));
    const { id: _h, ...business } = subject; // eslint-disable-line no-unused-vars
    return issueMdoc({ docType: doctypeFor(typeRow.type), claims: business, meta: { jti, issuer: issuer.did, credential_registry: `${base}/registry/${encodeURIComponent(jti)}` },
      deviceJwk: holder.pub, signer, x5c: await issuerX5c(issuer), validFrom: now, validUntil: until, status: { status_list: { idx: statusIndex, uri: `${base}/token-status` } } });
  }
  throw bad('unsupported format', 'unsupported_credential_format');
}

// ---------------- BTN events from the issuer (pointers and hashes only) ----------------
const entityOf = (did) => String(did).replace(/:users:[^:]+$/, '');
async function emitIssued(issuer, offer, subject, jti, holderDid) {
  const { docKey, docType } = docKeyFor(offer.type, subject);
  const type = issuanceEventType(offer.type, subject);
  const amount = subject.invoiceValue ?? subject.amount;
  const data = {
    credentialType: offer.type, version: subject.version, currency: subject.currency, valueBand: valueBand(amount), stage: subject.stage,
    invoiceCount: Array.isArray(subject.invoiceRefs) ? subject.invoiceRefs.length : undefined, iecStatus: subject.status,
    scope: Array.isArray(subject.scope) ? subject.scope : undefined, hasLimit: subject.signingLimitInr != null ? true : undefined,
    supersedesRef: offer.supersedes_jti || undefined,
  };
  await emit({ actorDid: issuer.did, type, subjectRef: entityOf(holderDid), credentialRef: jti, docKey, docType, data });
  if (offer.supersedes_jti) await emit({ actorDid: issuer.did, type: 'CREDENTIAL_SUPERSEDED', subjectRef: entityOf(holderDid), credentialRef: offer.supersedes_jti, docKey, docType, data: { credentialType: offer.type, supersededByRef: jti } });
  if (offer.moves_jti) await emit({ actorDid: issuer.did, type: 'CREDENTIAL_REISSUED', subjectRef: entityOf(holderDid), credentialRef: jti, docKey, docType, data: { credentialType: offer.type, previousRef: offer.moves_jti } });
}
async function emitLifecycle(issuerId, r, type, data = {}) {
  const issuer = await db.one('select did from issuers where id=$1', [issuerId]);
  const { docKey, docType } = docKeyFor(r.type, r.claims || {});
  await emit({ actorDid: issuer.did, type, subjectRef: entityOf(r.subject_did), credentialRef: r.jti, docKey, docType, data: { credentialType: r.type, ...data } });
}

// ---------------- lifecycle actions by the issuer ----------------
async function getIssued(issuerId, id) {
  const r = await db.one('select * from issued_credentials where id=$1 and issuer_id=$2', [id, issuerId]);
  if (!r) throw notFound('Credential not found');
  return r;
}
export async function revokeIssued(issuerId, id, reason, actor = 'admin') {
  const r = await getIssued(issuerId, id);
  await flip(issuerId, 'revocation', r.status_index, true);
  await db.query("update issued_credentials set status='revoked', reason=$2, updated_at=now() where id=$1", [id, reason || 'revoked']);
  await audit({ actor, action: 'credential.revoked', target: r.jti, detail: { reason } });
  await emitLifecycle(issuerId, r, 'CREDENTIAL_REVOKED', { reason: reason || 'revoked' });
}
export async function suspendIssued(issuerId, id, on, actor = 'admin') {
  const r = await getIssued(issuerId, id);
  if (r.status === 'revoked') throw bad('A revoked credential cannot be suspended or reinstated', 'revoked');
  await flip(issuerId, 'suspension', r.status_index, on);
  await db.query('update issued_credentials set status=$2, updated_at=now() where id=$1', [id, on ? 'suspended' : 'active']);
  await audit({ actor, action: on ? 'credential.suspended' : 'credential.reinstated', target: r.jti });
  await emitLifecycle(issuerId, r, on ? 'CREDENTIAL_SUSPENDED' : 'CREDENTIAL_REINSTATED');
}

export async function listIssued(issuerId) {
  return db.query('select id, jti, type, subject_did, claims, status, reason, supersedes_jti, superseded_by_jti, created_at, format, copies, notified from issued_credentials where issuer_id=$1 order by created_at desc', [issuerId]);
}

// Public status record: anyone who knows the credential's id may look it up.
// Also lists credit/debit notes raised against an invoice, so a lender cannot be shown an invoice with its notes hidden.
// Post-quantum anchor: ML-DSA-65 over the fingerprints of every copy issued. Published in the issuer registry, so a
// verifier can trust the credential even after elliptic-curve signatures can be forged.
async function makeAnchor(issuer, jti, format, tokens) {
  if (!pqEnabled()) return null;
  const digests = tokens.map((t) => anchorDigest(format, t)).filter(Boolean);
  if (!digests.length) return null;
  return { ...(await pqSignDetached(issuer.did, anchorMessage(jti, digests))), digests };
}

export async function registryEntry(slug, jti) {
  const i = await getIssuerBySlug(slug);
  if (!i) return null;
  const r = await db.one('select * from issued_credentials where issuer_id=$1 and jti=$2', [i.id, jti]);
  if (!r) return null;
  const out = { jti: r.jti, type: r.type, status: r.status, reason: r.reason || undefined, supersedes: r.supersedes_jti || undefined, supersededBy: r.superseded_by_jti || undefined, issuer: i.did, ...(r.pq_anchor ? { pqAnchor: r.pq_anchor } : {}) };
  if (r.type === 'InvoiceCredential') {
    const invNo = r.claims.invoiceNumber;
    const notes = await db.query(
      `select jti, type, status, claims from issued_credentials where issuer_id=$1 and type in ('CreditNoteCredential','DebitNoteCredential') and refs->'invoiceNumber' @> $2::jsonb`,
      [i.id, JSON.stringify([invNo])]);
    out.notes = notes.map((n) => ({ jti: n.jti, type: n.type, status: n.status, noteNumber: n.claims.noteNumber, amount: n.claims.amount, currency: n.claims.currency }));
  }
  return out;
}


// ---------------- move to another wallet (holder-initiated re-issue) ----------------
// The holder signs a request with the key the credential is bound to. The issuer decides whether to allow it.
// The issuer answers with a normal OpenID4VCI offer, so the receiving wallet can be ANY OpenID4VCI wallet.
// When the new credential is collected, the old one is revoked (see credentialEndpoint).
export async function reissueEndpoint(slug, body) {
  const issuer = await getIssuerBySlug(slug);
  if (!issuer) throw notFound('Issuer not found');
  let req;
  try { req = parseJwt(String(body.move_request || '')); } catch { throw bad('invalid_request: move_request is not a JWT', 'invalid_request'); }
  const { header, payload: p } = req;
  if (header.typ !== 'el-move-request+jwt' || !header.kid) throw bad('invalid_request: wrong type or missing kid', 'invalid_request');
  const old = await db.one('select * from issued_credentials where issuer_id=$1 and jti=$2', [issuer.id, p.jti || '']);
  if (!old) throw bad('invalid_request: this issuer did not issue that credential', 'unknown_credential');
  if (header.kid.split('#')[0] !== old.subject_did) throw bad('invalid_request: only the current holder may move a credential', 'not_holder');
  let pub;
  try { pub = await resolveKey(header.kid); } catch (e) { throw bad(`invalid_request: cannot resolve holder key (${e.message})`, 'invalid_request'); }
  if (!verifyJwtSignature(req, pub.publicJwk)) throw bad('invalid_request: signature', 'invalid_request');
  if (p.aud !== issuerBase(slug) || !p.nonce || Math.abs(nowSec() - (p.iat || 0)) > 600 || (p.exp && p.exp < nowSec())) throw bad('invalid_request: audience, nonce or time', 'invalid_request');
  if (old.status !== 'active') throw bad(`This credential is ${old.status} and cannot be moved`, 'not_movable');
  if (p.new_holder != null && !/^did:/.test(String(p.new_holder))) throw bad('invalid_request: new_holder must be a DID', 'invalid_request');
  const typeRow = await getType(old.type);
  const claims = { ...old.claims };
  delete claims.id;
  // a newer request supersedes any earlier, uncollected move offer for the same credential
  await db.query('update credential_offers set expires_at=now() where moves_jti=$1 and issuer_id=$2 and redeemed_at is null', [old.jti, issuer.id]);
  try {
    return await createOffer(issuer.id, { type: old.type, claims, movesJti: old.jti, newHolder: p.new_holder || null, moveNonce: `${old.jti}|${p.nonce}`, ttlMinutes: 60 }, header.kid.split('#')[0])
      .then((o) => ({ offer_uri: o.offerUri, deep_link: o.deepLink, expires_at: o.expiresAt, credential_type: typeRow?.display_name || old.type }));
  } catch (e) {
    if (/duplicate key|unique/i.test(e.message)) throw bad('invalid_request: this move request was already used', 'replayed');
    throw e;
  }
}
