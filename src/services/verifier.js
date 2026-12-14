import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, notFound, randomToken, nowSec } from '../lib/util.js';
import { createKey, getSigner, didDocument, fullDidDocument, ensureKey, getPublicJwk } from '../lib/keystore.js';
import { verifierDid, resolveKey, resolveDid } from '../lib/did.js';
import { FORMATS } from '../lib/formats.js';
import { buildDcql } from '../lib/dcql.js';
import { generateKey, publicOnly, jweDecrypt, thumbprint, isKem, PURE_KEM_ALGS } from '../lib/jose.js';
import { kemOffer, encPreference } from '../lib/pqSuites.js';
import { verifyCompanion, pqEnabled } from '../lib/pq.js';
import { leafFor, testCa, certHash } from '../lib/x509.js';
import { encrypt, decrypt } from '../lib/crypto.js';
import { b64u } from '../lib/util.js';
import { request as httpRequest } from '../lib/safefetch.js';
import { emit, invoiceDocKey, docKeyFor } from './btnEvents.js';
import { sha256b64u } from '../lib/util.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { verifyCredential } from './verify.js';
import { audit } from './audit.js';
import { registrationCertFor } from './identification.js';

// ----------------------------------------------------------------------------
// VERIFIER TEST KIT: plays the part of the financing interface / bank.
// It asks the wallet for the four credentials, verifies them and applies the
// recourse-financing checks. The credit decision itself stays with the bank.
// ----------------------------------------------------------------------------
export const verifierBase = (slug) => `${config.origin}/verifier`;

export async function createVerifier({ name, slug }, actor = 'admin') {
  slug = String(slug || '').toLowerCase().trim();
  if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(slug)) throw bad('Short name must be lowercase letters, digits and dashes', 'bad_slug');
  if (!name?.trim()) throw bad('Enter the bank or application name', 'bad_name');
  if (await db.one('select 1 as x from verifiers where slug=$1', [slug])) throw bad('A verifier with this short name already exists', 'slug_taken');
  const id = uuid();
  const did = verifierDid(slug);
  await db.tx(async (t) => {
    await t.query('insert into verifiers(id,slug,name,did) values($1,$2,$3,$4)', [id, slug, name.trim(), did]);
    await createKey('verifier', id, did, t);
  });
  await audit({ actor, action: 'verifier.created', target: did });
  return db.one('select * from verifiers where id=$1', [id]);
}
export const listVerifiers = () => db.query('select * from verifiers order by created_at');
export async function verifierDidDoc(slug) {
  const v = await db.one('select * from verifiers where slug=$1', [slug]);
  if (!v) return null;
  const doc = await fullDidDocument(v.did);
  return { ...doc, service: [{ id: `${v.did}#linked-domain`, type: 'LinkedDomains', serviceEndpoint: { origins: [config.origin] } }] };
}

const PRESETS = {
  recourse_financing: ({ requireShipping, notify }) => ({
    credentials: [
      { id: 'iec', type: 'IECDIACredential', claims: [{ name: 'iec' }, { name: 'legalName' }, { name: 'status' }] },
      { id: 'dsa', type: 'DSACredential', claims: [{ name: 'iec' }, { name: 'delegateName' }, { name: 'scope' }, { name: 'signingLimitInr', required: false }] },
      { id: 'invoice', type: 'InvoiceCredential', claims: [
        { name: 'invoiceNumber' }, { name: 'invoiceDate' }, { name: 'sellerIec' }, { name: 'version' }, { name: 'buyerName' },
        { name: 'currency' }, { name: 'invoiceValue' }, { name: 'dueDate', required: false }, { name: 'irn', required: false }, { name: 'buyerCountry', required: false }] },
      { id: 'shipping', type: 'ShippingBillCredential', required: !!requireShipping, claims: [
        { name: 'shippingBillNumber' }, { name: 'iec' }, { name: 'stage' }, { name: 'invoiceRefs' }, { name: 'version' }, { name: 'fobValue', required: false }] },
    ],
  }),
};

// Protocol options for a request (all OpenID4VP 1.0 features the kit can rehearse):
//   kind: presentation | login (SIOPv2)       formats: accepted credential formats (DCQL credential_sets alternatives)
//   clientIdPrefix: decentralized_identifier | x509_san_dns | x509_hash | redirect_uri
//   responseMode: direct_post | direct_post.jwt (encrypted)      transactionData: ask the holder to sign a financing request
//   legacyPE: use DIF Presentation Exchange 2.0 instead of DCQL      requestUriMethod: get | post
const PREFIXES = ['decentralized_identifier', 'x509_san_dns', 'x509_hash', 'redirect_uri', 'openid_federation'];
export async function createRequest(verifierId, { preset = 'recourse_financing', purpose, requireShipping = false, notify = true, query, purposeCode = 'INVOICE_FINANCING', consentType = 'time_bound', periodDays = 90, maxUses = null, retentionDays = 90,
  kind = 'presentation', formats = ['vc+sd-jwt'], clientIdPrefix = 'decentralized_identifier', responseMode = 'direct_post', transactionData = false, legacyPE = false, requestUriMethod = 'get', sameDevice = false } = {}) {
  const v = await db.one('select * from verifiers where id=$1', [verifierId]);
  if (!v) throw notFound('Verifier not found');
  if (!PREFIXES.includes(clientIdPrefix)) throw bad(`clientIdPrefix must be one of ${PREFIXES.join(', ')}`, 'bad_option');
  if (!['direct_post', 'direct_post.jwt'].includes(responseMode)) throw bad('responseMode must be direct_post or direct_post.jwt', 'bad_option');
  const fmts = [].concat(formats || ['vc+sd-jwt']).filter((f) => FORMATS.includes(f));
  if (!fmts.length) throw bad(`formats must be from ${FORMATS.join(', ')}`, 'bad_option');
  const simple = kind === 'login' ? [] : (query?.credentials || PRESETS[preset]?.({ requireShipping, notify })?.credentials);
  if (kind !== 'login' && !simple?.length) throw bad('No credential query supplied', 'bad_query');
  const dcql = kind === 'login' ? null : buildDcql(simple, fmts);
  let encKeyEnc = null;
  if (responseMode === 'direct_post.jwt') {
    // one classical key (every wallet) and, unless the policy is classic, quantum-safe hybrid KEM keys wallets may prefer
    // (profile balanced: X-Wing; high: ML-KEM-1024 + P-384 and X-Wing; standalone ML-KEM only with PQ_ALLOW_PURE_KEM=true)
    const k = generateKey('ES256');
    const keys = [{ ...k.privateJwk, kid: `enc-${randomToken(6)}` }];
    if (pqEnabled()) for (const alg of kemOffer(config)) keys.push({ ...generateKey(alg).privateJwk, kid: `pq-${randomToken(6)}` });
    encKeyEnc = encrypt(JSON.stringify({ keys }));
  }
  const options = { kind, formats: fmts, clientIdPrefix, responseMode, transactionData: !!transactionData && kind !== 'login', legacyPE: !!legacyPE, requestUriMethod, sameDevice: !!sameDevice };
  const id = uuid();
  const nonce = randomToken(16);
  const state = randomToken(16);
  const expires = new Date(Date.now() + 30 * 60000);
  await db.query('insert into verifier_requests(id,verifier_id,purpose,nonce,state,query,expires_at,options,enc_key_enc) values($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb,$9)',
    [id, v.id, purpose || (kind === 'login' ? 'Sign in with your wallet' : 'Recourse invoice financing'), nonce, state,
      j({ dcql, simple, requireShipping, notify, purposeCode, consent: { type: consentType, period_days: Number(periodDays) || 90, ...(maxUses ? { max_uses: Number(maxUses) } : {}), retention_days: Number(retentionDays) || 90 } }), expires, j(options), encKeyEnc]);
  const requestUri = `${verifierBase()}/requests/${id}/object`;
  const clientId = await clientIdFor(v, options, id);
  const deepLink = `openid4vp://?client_id=${encodeURIComponent(clientId)}&request_uri=${encodeURIComponent(requestUri)}${requestUriMethod === 'post' ? '&request_uri_method=post' : ''}`;
  const linkQuery = deepLink.slice(deepLink.indexOf('?') + 1);
  return { id, requestUri, deepLink, clientId, walletLink: `${config.origin}/#/present?request_uri=${encodeURIComponent(requestUriMethod === 'post' ? deepLink : requestUri)}`,
    // the same request for other wallets: custom schemes used by EU wallets, and an https link any web wallet can register
    links: { openid4vp: deepLink, haip: `haip-vp://?${linkQuery}`, eudi: `eudi-openid4vp://?${linkQuery}`, mdoc: `mdoc-openid4vp://?${linkQuery}`, btnWebWallet: `${config.origin}/wallet/authorize?${linkQuery}` },
    expiresAt: expires.toISOString(), options };
}

// The verifier's P-256 key, certified by the (test) CA, for x509_* client identifiers
async function verifierX5c(v) {
  const kid = await ensureKey(v.did, 'ES256', 'verifier', v.id);
  const leaf = await leafFor(`verifier:${v.slug}`, await getPublicJwk(kid), { dns: config.hostname, cn: v.name });
  return { kid, x5c: [leaf, (await testCa()).der] };
}
async function clientIdFor(v, o, id) {
  if (o.clientIdPrefix === 'x509_san_dns') return `x509_san_dns:${config.hostname}`;
  if (o.clientIdPrefix === 'x509_hash') return `x509_hash:${certHash((await verifierX5c(v)).x5c[0])}`;
  if (o.clientIdPrefix === 'redirect_uri') return `redirect_uri:${verifierBase()}/response/${id}`;
  if (o.clientIdPrefix === 'openid_federation') return `openid_federation:${config.origin}/verifiers/${v.slug}`;
  return `decentralized_identifier:${v.did}`;
}
// the identity the wallet will record (consent receipts are addressed to it)
const identityOf = (clientId) => (clientId.startsWith('decentralized_identifier:') ? clientId.slice('decentralized_identifier:'.length) : clientId);

const TX_TYPE = 'btn_financing_v1';
function presentationDefinition(simple, formats) {
  const fmt = Object.fromEntries(formats.map((f) => [f === 'jwt_vc_json' ? 'jwt_vp_json' : f === 'ldp_vc' ? 'ldp_vp' : f, {}]));
  // PE 2.0 has no optional descriptors without submission_requirements; optional credentials are left out
  return { id: `btn-${randomToken(6)}`, input_descriptors: simple.filter((c) => c.required !== false).map((c) => ({
    id: c.id, name: c.type, format: fmt,
    constraints: { limit_disclosure: 'required', fields: [{ path: ['$.type', '$.vct'], filter: { type: 'array', contains: { const: c.type } } },
      ...(c.claims || []).map((x) => ({ path: [`$.credentialSubject.${x.name}`, `$.${x.name}`], ...(x.required === false ? { optional: true } : {}) }))] },
  })) };
}

export async function requestObject(id, { walletNonce = null, dcApi = false } = {}) {
  const r = await db.one('select * from verifier_requests where id=$1', [id]);
  if (!r) return null;
  const v = await db.one('select * from verifiers where id=$1', [r.verifier_id]);
  const o = { kind: 'presentation', formats: ['vc+sd-jwt'], clientIdPrefix: 'decentralized_identifier', responseMode: 'direct_post', ...(r.options || {}) };
  const { dcql, simple, notify, purposeCode, consent } = r.query;
  const clientId = await clientIdFor(v, o, r.id);
  const login = o.kind === 'login';
  const encList = encKeys(r);
  const regCert = login ? null : await registrationCertFor([v.did, clientId]);
  const payload = {
    ...(regCert ? { verifier_info: [{ format: 'registration_cert', data: regCert }] } : {}),
    iss: v.did, client_id: clientId, client_name: v.name, nonce: r.nonce, state: r.state,
    response_type: login ? 'id_token' : 'vp_token', ...(login ? { scope: 'openid', id_token_type: 'subject_signed' } : {}),
    ...(dcApi ? { response_mode: o.responseMode === 'direct_post.jwt' ? 'dc_api.jwt' : 'dc_api', expected_origins: [config.origin] } : { response_mode: o.responseMode, response_uri: `${verifierBase()}/response/${r.id}` }), purpose: r.purpose,
    aud: 'https://self-issued.me/v2', iat: nowSec(), exp: Math.floor(new Date(r.expires_at).getTime() / 1000),
    ...(walletNonce ? { wallet_nonce: walletNonce } : {}),
    client_metadata: {
      client_name: v.name,
      vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256', 'EdDSA'], 'kb-jwt_alg_values': ['ES256', 'EdDSA'] }, 'vc+sd-jwt': {}, jwt_vc_json: { alg_values: ['EdDSA', 'ES256'] }, ldp_vc: { proof_type_values: ['DataIntegrityProof'], cryptosuite_values: ['eddsa-jcs-2022', 'ecdsa-jcs-2019', 'mldsa44-jcs-2024'] }, mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] } },
      ...(encList.length ? { jwks: { keys: encList.map((k) => ({ ...publicOnly(k), use: 'enc', alg: k.kty === 'AKP' ? k.alg : 'ECDH-ES' })) }, encrypted_response_enc_values_supported: encPreference(config) } : {}),
    },
    ...(login ? {} : o.legacyPE ? { presentation_definition: presentationDefinition(simple, o.formats) } : { dcql_query: dcql }),
    ...(txFor(r, v, o).length ? { transaction_data: txFor(r, v, o) } : {}),
    ...(login ? {} : { retention_days: consent?.retention_days || 90, purpose_code: purposeCode || 'INVOICE_FINANCING',
      // what consent the verifier asks for (BTN-CDM); the holder may grant less, never more
      consent_request: consent || { type: 'time_bound', period_days: 90, retention_days: 90 } }),
    ...(notify && !login ? { notify_url: `${verifierBase()}/notify/${r.id}`, notify_description: `${v.name} asks to be told if any shared credential is later amended, revoked or cancelled.` } : {}),
  };
  if (o.clientIdPrefix === 'redirect_uri') return `${b64u.encJson({ alg: 'none', typ: 'oauth-authz-req+jwt' })}.${b64u.encJson(payload)}.`;
  if (o.clientIdPrefix === 'openid_federation') {
    // signed with the verifier's federation key (the one its entity configuration lists, and the trust anchor vouches for)
    const kid = await ensureKey(v.did, 'ES256', 'verifier', v.id);
    return (await getSigner(kid)).signJwt({ typ: 'oauth-authz-req+jwt', kid: thumbprint(await getPublicJwk(kid)) }, payload, { kid: false });
  }
  if (o.clientIdPrefix === 'x509_san_dns' || o.clientIdPrefix === 'x509_hash') {
    const { kid, x5c } = await verifierX5c(v);
    return (await getSigner(kid)).signJwt({ typ: 'oauth-authz-req+jwt', x5c }, payload, { kid: false });
  }
  return (await getSigner(`${v.did}#key-1`)).signJwt({ typ: 'oauth-authz-req+jwt' }, payload);
}

// ---------------------------------------------------------------- receiving and judging a presentation
export async function receiveResponse(id, body) {
  const r = await db.one('select * from verifier_requests where id=$1', [id]);
  if (!r) throw notFound('Request not found');
  if (r.status !== 'pending') throw bad('This request has already been answered', 'already_answered');
  if (new Date(r.expires_at) < new Date()) {
    await db.query("update verifier_requests set status='expired' where id=$1", [id]);
    throw bad('This request has expired', 'expired');
  }
  const o = { kind: 'presentation', formats: ['vc+sd-jwt'], clientIdPrefix: 'decentralized_identifier', responseMode: 'direct_post', ...(r.options || {}) };
  // direct_post.jwt: the whole answer arrives encrypted to a key we published for this request
  let encrypted = false; let encUsed = null; let encAlg = null;
  if (body.response) {
    if (!r.enc_key_enc) throw bad('This request did not ask for an encrypted answer', 'invalid_request');
    try {
      const hdr = JSON.parse(Buffer.from(String(body.response).split('.')[0], 'base64url').toString());
      const key = encKeys(r).find((k) => (hdr.kid ? k.kid === hdr.kid : true) && (isKem(hdr.alg) ? k.kty === 'AKP' && k.alg === hdr.alg : k.kty === 'EC'));
      if (PURE_KEM_ALGS.includes(hdr.alg) && !config.pqAllowPure) throw new Error(`${hdr.alg} on its own is not accepted: this deployment wants hybrid post-quantum only`);
      if (!key) throw new Error('no matching key');
      body = JSON.parse(jweDecrypt(body.response, key).plaintext); encrypted = true; encUsed = publicOnly(key); encAlg = hdr.alg;
    } catch (e) { throw bad(`Encrypted response could not be opened: ${e.message}`, 'invalid_request'); }
  } else if (o.responseMode === 'direct_post.jwt') throw bad('This request requires an encrypted answer (direct_post.jwt)', 'invalid_request');
  if (body.state !== r.state) throw bad('State does not match', 'bad_state');
  const v = await db.one('select * from verifiers where id=$1', [r.verifier_id]);
  const clientId = await clientIdFor(v, o, r.id);
  if (o.kind === 'login') return receiveLogin(r, v, clientId, body);
  const parseMaybe = (x) => { if (typeof x !== 'string') return x; try { return JSON.parse(x); } catch { return x; } };
  let vp = parseMaybe(body.vp_token ?? {});
  // Presentation Exchange (older wallets): vp_token is one VP or an array, mapped by presentation_submission
  const sub = parseMaybe(body.presentation_submission);
  if (sub?.descriptor_map) {
    const arr = Array.isArray(vp) ? vp : [vp];
    const mapped = {};
    for (const d of sub.descriptor_map) {
      const m = /^\$\[(\d+)\]$/.exec(d.path);
      mapped[d.id] = [d.path === '$' ? (Array.isArray(vp) ? vp[0] : vp) : m ? arr[Number(m[1])] : undefined];
    }
    vp = mapped;
  } else if (typeof vp !== 'object' || Array.isArray(vp)) throw bad('vp_token must be an object keyed by query id', 'invalid_request');
  // DCQL alternatives (iec, iec.dc, iec.ldp ...) all count as the logical credential "iec"
  const byLogical = {};
  for (const [k, val] of Object.entries(vp)) if (val !== undefined) byLogical[k.split('.')[0]] ||= { queryId: k, tok: [].concat(val)[0] };
  const checksByCred = {};
  const verified = {};
  const requested = r.query.simple || r.query.dcql.credentials;
  const txList = txFor(r, v, o);
  const encPub = encUsed;
  const responseUri = `${verifierBase()}/response/${r.id}`;

  for (const cq of requested) {
    const hit = byLogical[cq.id];
    const tok = hit?.tok;
    if (!tok) {
      checksByCred[cq.id] = { type: cq.type, presented: false, required: cq.required !== false, checks: [], ok: cq.required === false };
      continue;
    }
    const wantsTx = cq.id === 'invoice' && txList.length;
    let res = await verifyCredential(tok, { expectKb: { aud: clientId, nonce: r.nonce, responseUri, encJwk: encrypted ? encPub : null, dcApiOrigin: body.__dcApiOrigin || null, ...(wantsTx ? { transactionData: txList } : {}) }, partial: true, strictStatus: true });
    if (wantsTx && !res.checks.some((c) => c.id === 'transaction_data')) res.checks.push({ id: 'transaction_data', label: 'Holder approved exactly this transaction', ok: false, detail: `The ${res.format} format cannot carry the signed transaction` });
    if (res.type !== cq.type) res.checks.push({ id: 'type', label: 'Is the credential type that was asked for', ok: false, detail: `Asked for ${cq.type}, received ${res.type}` });
    for (const c of cq.claims || []) {
      if (c.required !== false && !(res.subject && c.name in res.subject)) res.checks.push({ id: `claim_${c.name}`, label: `Claim "${c.name}" disclosed`, ok: false, detail: 'Required claim was not shared' });
    }
    verified[cq.id] = res;
    checksByCred[cq.id] = {
      type: cq.type, presented: true, required: cq.required !== false, ok: res.ok, status: res.status, issuer: res.issuer, issuerName: res.trust?.name || null,
      jti: res.jti, holder: res.holderDid, checks: res.checks, shared: res.subject ? Object.fromEntries(Object.entries(res.subject)) : {},
      validUntil: res.validUntil, format: res.format, queryId: hit.queryId,
    };
  }
  // SD-JWT VC binds to a bare key (cnf.jwk). Find whose key it is: the presenting wallet's DID document (or a person under it).
  const hints = parseMaybe(body.holder_dids) || {};
  for (const [qid, res] of Object.entries(verified)) {
    const jwk = res.payload?.cnf?.jwk;
    if (res.holderDid || !jwk || !body.wallet_did) continue;
    const hinted = [hints[checksByCred[qid]?.queryId], ...Object.values(hints)].filter((d) => typeof d === 'string' && d.startsWith(`${body.wallet_did}:users:`));
    const owners = [...new Set([body.wallet_did, ...hinted, ...Object.values(verified).map((x) => x.holderDid?.split('#')[0]).filter((d) => d && d.startsWith(`${body.wallet_did}:users:`))])];
    for (const d of owners) {
      try {
        const doc = await resolveDid(d, { fresh: true });
        const vm = (doc.verificationMethod || []).find((m) => m.publicKeyJwk?.x === jwk.x && m.publicKeyJwk?.y === jwk.y);
        if (vm) { res.holderDid = vm.id; break; }
      } catch { /* not resolvable */ }
    }
  }
  const cross = await crossChecks(verified, body.wallet_did, r.query.requireShipping);
  const missingRequired = Object.values(checksByCred).filter((c) => c.required && !c.presented);
  const allCredsOk = Object.values(checksByCred).every((c) => !c.presented || c.ok);
  const crossOk = cross.every((c) => c.ok);
  const accepted = allCredsOk && crossOk && missingRequired.length === 0;
  const invoice = verified.invoice;

  // CONSENT: the wallet sends a signed consent receipt. Check it is genuine, for us, and covers this purpose.
  const consent = await checkConsentReceipt(body.consent_receipt, { verifierDid: identityOf(clientId), walletDid: body.wallet_did, consentId: body.consent_id, pq: parseMaybe(body.consent_receipt_pq) });
  cross.push({ id: 'consent', label: 'Signed consent receipt received and valid', ok: consent.ok, warn: !consent.present, detail: consent.detail });
  const consentOk = consent.ok || !consent.present;

  let duplicate = null;
  let docKey = null;
  if (accepted && consentOk && invoice?.subject) {
    const key = `${invoice.subject.sellerIec}|${invoice.subject.invoiceNumber}`;
    docKey = invoiceDocKey(invoice.subject.sellerIec, invoice.subject.invoiceNumber);
    const prior = await db.one('select * from financing_events where invoice_key=$1', [key]);
    if (prior && prior.request_id !== id && prior.verifier_id === v.id) {
      duplicate = prior;
      cross.push({ id: 'duplicate', label: 'Invoice not already financed', ok: false, detail: `Already presented for financing here (request ${prior.request_id.slice(0, 8)}, ${prior.decision})` });
    } else {
      // Ask the shared BTN registry for a lock, so a SECOND financier anywhere is stopped too.
      const lock = await emit({ actorDid: v.did, type: 'FINANCING_REQUESTED', subjectRef: body.wallet_did || null, credentialRef: invoice.jti, docKey, docType: 'invoice', consentRef: body.consent_id || null, data: { product: 'recourse_invoice_financing' }, now: true });
      const granted = lock?.outcome?.lock?.granted;
      if (lock?.delivered && granted === false) {
        duplicate = { registry: lock.outcome.lock };
        cross.push({ id: 'duplicate', label: 'Invoice not already financed', ok: false, detail: `BTN registry: invoice is already ${lock.outcome.lock.state} by another financier` });
        await emit({ actorDid: v.did, type: 'FINANCING_DUPLICATE_BLOCKED', credentialRef: invoice.jti, docKey, docType: 'invoice' });
      } else {
        await db.query('insert into financing_events(invoice_key,verifier_id,request_id,decision) values($1,$2,$3,$4) on conflict do nothing', [key, v.id, id, 'ready_for_credit_review']);
        cross.push({ id: 'duplicate', label: 'Invoice not already financed', ok: true, warn: !lock?.delivered,
          detail: lock?.delivered ? 'BTN registry lock granted: no other financier holds this invoice' : `Recorded locally; BTN registry not reachable (${lock?.error || 'events off'})` });
      }
    }
  }
  const finalAccepted = accepted && consentOk && !duplicate;
  const result = { accepted: finalAccepted, decision: finalAccepted ? 'ready_for_credit_review' : 'not_accepted', credentials: checksByCred, cross, missingRequired: missingRequired.map((m) => m.type),
    walletDid: body.wallet_did, consentId: body.consent_id, consent: consent.terms || null, docKey, invoiceRef: invoice?.jti || null, receivedAt: new Date().toISOString(), events: [], decisions: [],
    protocol: { clientId, responseMode: o.responseMode, encrypted, encryption: encAlg, postQuantum: { encryption: isKem(encAlg), consentReceipt: consent.postQuantum?.present ? consent.postQuantum.ok : false }, legacyPE: !!sub?.descriptor_map, formats: Object.fromEntries(Object.entries(checksByCred).filter(([, c]) => c.presented).map(([k, c]) => [k, c.format])), transaction: txList.length ? JSON.parse(Buffer.from(txList[0], 'base64url').toString()) : null } };
  await db.query('update verifier_requests set status=$2, result=$3::jsonb where id=$1', [id, finalAccepted ? 'verified' : 'rejected', j(result)]);
  await audit({ actor: v.did, action: 'presentation.received', target: id, detail: { accepted: finalAccepted } });
  const types = Object.values(checksByCred).filter((c) => c.presented).map((c) => c.type);
  await emit({ actorDid: v.did, type: finalAccepted ? 'PRESENTATION_VERIFIED' : 'PRESENTATION_REJECTED', subjectRef: body.wallet_did || null, consentRef: body.consent_id || null,
    data: finalAccepted ? { credentialTypes: types, consentType: consent.terms?.type } : { credentialTypes: types, failedChecks: [...Object.values(checksByCred).flatMap((c) => c.checks || []), ...cross].filter((c) => !c.ok && !c.warn).map((c) => c.id) } });
  // same-device flow: send the person back to the bank's page (OpenID4VP redirect_uri in the response to direct_post)
  return { accepted: finalAccepted, decision: result.decision, request_id: id, ...(o.sameDevice ? { redirect_uri: `${config.origin}/#/verifier?request=${id}` } : {}) };
}

// Transaction data: the financing application the holder signs into the invoice presentation (deterministic, so it can be rebuilt to check)
function txFor(r, v, o) {
  if (!o.transactionData) return [];
  const ids = (r.query.dcql?.credentials || []).filter((c) => c.id.split('.')[0] === 'invoice' && String(c.format).includes('sd-jwt')).map((c) => c.id);
  if (!ids.length && !o.legacyPE) return [];
  return [b64u.encJson({ type: TX_TYPE, credential_ids: o.legacyPE ? ['invoice'] : ids, transaction_data_hashes_alg: ['sha-256'],
    product: 'Recourse invoice financing', financier: v.name, reference: r.id, statement: `I apply to ${v.name} for recourse financing of the invoice I am sharing.` })];
}

// SIOPv2: the wallet proves control of a DID (sign in), no credentials.
async function receiveLogin(r, v, clientId, body) {
  const checks = [];
  let sub = null;
  try {
    const p = parseJwt(String(body.id_token || ''));
    sub = p.payload.sub;
    if (p.payload.sub_jwk) {
      // SIOPv2 JWK thumbprint subject: a pairwise pseudonym, a different key for every site
      const ok = p.payload.iss === sub && thumbprint(p.payload.sub_jwk) === sub && verifyJwtSignature(p, p.payload.sub_jwk);
      checks.push({ id: 'signature', label: 'Signed by the key it names (self-issued, pairwise)', ok, detail: ok ? `pairwise subject ${sub}` : 'signature or thumbprint mismatch' });
    } else {
      const kid = p.header.kid;
      const pub = await resolveKey(kid);
      const ok = p.payload.iss === sub && kid.startsWith(`${sub}#`) && verifyJwtSignature(p, pub.publicJwk);
      checks.push({ id: 'signature', label: 'Signed by the DID it names (self-issued)', ok, detail: ok ? sub : 'signature or iss/sub mismatch' });
    }
    checks.push({ id: 'audience', label: 'Made for this verifier and this request', ok: p.payload.aud === clientId && p.payload.nonce === r.nonce, detail: `aud ${p.payload.aud}` });
    checks.push({ id: 'fresh', label: 'Recent', ok: Math.abs(nowSec() - (p.payload.iat || 0)) < 600 && (p.payload.exp || 0) > nowSec(), detail: new Date((p.payload.iat || 0) * 1000).toISOString() });
  } catch (e) { checks.push({ id: 'format', label: 'id_token is valid', ok: false, detail: e.message }); }
  const accepted = checks.every((c) => c.ok);
  const result = { accepted, kind: 'login', subject: sub, checks, receivedAt: new Date().toISOString(), credentials: {}, cross: [], decision: accepted ? 'signed_in' : 'not_accepted' };
  await db.query('update verifier_requests set status=$2, result=$3::jsonb where id=$1', [r.id, accepted ? 'verified' : 'rejected', j(result)]);
  await audit({ actor: v.did, action: 'wallet.login', target: r.id, detail: { subject: sub, accepted } });
  return { accepted, request_id: r.id };
}

// A consent receipt (typ btn-consent+jwt) must be signed by a person of the presenting wallet, addressed to us.
// stored as one JWK (older requests) or { keys: [...] }
function encKeys(r) {
  if (!r.enc_key_enc) return [];
  const v = JSON.parse(decrypt(r.enc_key_enc));
  return v.keys || [v];
}

async function checkConsentReceipt(jwt, { verifierDid, walletDid, consentId, pq = null }) {
  if (!jwt) return { present: false, ok: false, detail: 'No consent receipt sent (older wallet). Treat as one-time use.' };
  try {
    const p = parseJwt(String(jwt));
    if (p.header.typ !== 'btn-consent+jwt') throw new Error('wrong type');
    const signerDid = p.header.kid.split('#')[0];
    if (signerDid !== p.payload.iss) throw new Error('not signed by its issuer');
    if (!walletDid || (signerDid !== walletDid && !signerDid.startsWith(`${walletDid}:users:`))) throw new Error('not signed by a person of the presenting wallet');
    const pub = await resolveKey(p.header.kid);
    if (!verifyJwtSignature(p, pub.publicJwk)) throw new Error('signature');
    if (p.payload.aud !== verifierDid) throw new Error('addressed to another verifier');
    if (consentId && p.payload.jti !== consentId) throw new Error('does not match the consent id');
    if (p.payload.exp && p.payload.exp < nowSec()) throw new Error('consent period has ended');
    const c = p.payload.consent || {};
    const terms = { id: p.payload.jti, type: c.type, purposeCode: c.purposeCode, validFrom: c.validFrom, validUntil: c.validUntil, maxUses: c.maxUses, retentionDays: c.retentionDays,
      thirdPartySharing: c.thirdPartySharing, crossBorderTransfer: c.crossBorderTransfer, updateNotifications: c.updateNotifications, grantedBy: c.grantedBy, statusUri: c.withdrawal?.statusUri,
      receiptHash: sha256b64u(String(jwt)) };
    const pqCheck = await verifyCompanion(jwt, pq, { expectDid: signerDid });
    if (pqCheck.present && !pqCheck.ok) throw new Error(pqCheck.detail);
    if (!pqCheck.ok) throw new Error(pqCheck.detail); // pq-required and missing
    terms.postQuantum = pqCheck.present ? pqCheck.alg : null;
    return { present: true, ok: true, terms, postQuantum: pqCheck, detail: `${c.type === 'standing' ? 'Standing permission' : c.type === 'time_bound' ? 'For a set period' : 'Just this once'} until ${String(c.validUntil).slice(0, 10)}, keep data ${c.retentionDays} days, third-party sharing ${c.thirdPartySharing ? 'allowed' : 'not allowed'}, signed by ${c.grantedBy?.did}` };
  } catch (e) {
    return { present: true, ok: false, detail: `Consent receipt not valid: ${e.message}` };
  }
}

// Ask the BTN Consent Registry whether a consent is still active (before relying on it again).
export async function checkConsentStatus(requestId) {
  const r = await db.one('select * from verifier_requests where id=$1', [requestId]);
  const uri = r?.result?.consent?.statusUri;
  if (!uri) throw bad('No consent recorded for this request', 'no_consent');
  const res = await httpRequest(uri);
  if (res.status !== 200) throw bad(`Consent registry answered ${res.status}`, 'registry_error');
  return res.json;
}

// The financier records its decision. Each one is a signed event; the registry updates the invoice's financing state.
const DECISIONS = { sanctioned: 'INVOICE_FINANCED', declined: 'FINANCING_DECLINED', disbursed: 'FINANCE_DISBURSED', repaid: 'FINANCE_REPAID', closed: 'FINANCING_CLOSED' };
export async function recordDecision(requestId, decision, actor = 'admin') {
  const type = DECISIONS[decision];
  if (!type) throw bad('Decision must be sanctioned, declined, disbursed, repaid or closed', 'bad_decision');
  const r = await db.one('select * from verifier_requests where id=$1', [requestId]);
  if (!r || r.status !== 'verified' || !r.result?.docKey) throw bad('Only a verified financing request can get a decision', 'not_verified');
  const v = await db.one('select * from verifiers where id=$1', [r.verifier_id]);
  const out = await emit({ actorDid: v.did, type, subjectRef: r.result.walletDid || null, credentialRef: r.result.invoiceRef, docKey: r.result.docKey, docType: 'invoice', consentRef: r.result.consentId || null,
    data: type === 'INVOICE_FINANCED' ? { product: 'recourse_invoice_financing' } : {}, now: true });
  const result = { ...r.result, decisions: [...(r.result.decisions || []), { decision, at: new Date().toISOString(), registry: out?.outcome || null, delivered: !!out?.delivered }] };
  if (decision === 'declined' || decision === 'closed') {
    await db.query('delete from financing_events where request_id=$1', [requestId]);
  } else {
    await db.query('update financing_events set decision=$2 where request_id=$1', [requestId, decision]);
  }
  await db.query('update verifier_requests set result=$2::jsonb where id=$1', [requestId, j(result)]);
  await audit({ actor, action: `financing.${decision}`, target: requestId });
  return { decision, registry: out?.outcome || null, delivered: !!out?.delivered };
}

// Push a request into a wallet's inbox: find the wallet's inbox service in its DID document.
export async function sendToWallet(requestId, walletDid) {
  if (!/^did:web:/.test(String(walletDid || ''))) throw bad('Enter the wallet DID (did:web:...)', 'bad_did');
  const r = await db.one('select * from verifier_requests where id=$1', [requestId]);
  if (!r) throw notFound('Request not found');
  let doc;
  try { doc = await resolveDid(walletDid, { fresh: true }); } catch (e) { throw bad(`Could not read the wallet's DID document: ${e.message}`, 'bad_did'); }
  const svc = (doc.service || []).find((s) => s.type === 'BTNWalletInbox');
  if (!svc) throw bad('This wallet does not publish an inbox. Send it the link instead.', 'no_inbox');
  const res = await httpRequest(svc.serviceEndpoint, { method: 'POST', body: { request_uri: `${verifierBase()}/requests/${r.id}/object` } });
  if (res.status >= 300) throw bad(`The wallet refused: ${res.json?.error?.message || res.status}`, 'inbox_refused');
  return res.json;
}

// Checks that span several credentials: this is where "who is the exporter, who is signing and are they allowed to" is decided.
async function crossChecks(vc, walletDid, requireShipping) {
  const out = [];
  const add = (id, label, ok, detail, warn = false) => out.push({ id, label, ok, warn, detail });
  const iec = vc.iec?.subject; const dsa = vc.dsa?.subject; const inv = vc.invoice?.subject; const sb = vc.shipping?.subject;
  if (!iec || !dsa || !inv) { add('complete', 'IEC DIA, DSA and Invoice VC all presented', false, 'One or more required credentials were not presented'); return out; }

  add('iec_active', 'Exporter\'s IEC is active', iec.status === 'Active', `IEC ${iec.iec} status: ${iec.status}`);
  const iecs = [iec.iec, dsa.iec, inv.sellerIec, ...(sb ? [sb.iec] : [])];
  add('iec_match', 'Same IEC on every credential', new Set(iecs).size === 1, `IECs seen: ${[...new Set(iecs)].join(', ')}`);

  const invHolder = vc.invoice.holderDid?.split('#')[0];
  const iecHolder = vc.iec.holderDid?.split('#')[0];
  const dsaHolder = vc.dsa.holderDid?.split('#')[0];
  add('same_exporter', 'IEC DIA and Invoice are held by the same exporter wallet', invHolder === iecHolder && (!walletDid || walletDid === invHolder), `Wallet ${invHolder}`);

  // AUTHORITY: the signer must be a delegate of this exporter and the DSA must cover financing.
  add('delegate_of_exporter', 'Signer is a delegate of the exporter\'s wallet', !!dsaHolder && !!invHolder && dsaHolder.startsWith(`${invHolder}:users:`), `Signer DID ${dsaHolder}`);
  const scope = [].concat(dsa.scope || []);
  add('dsa_scope', 'Signing authorisation covers financing', scope.includes('financing') || scope.includes('all'), `Scope: ${scope.join(', ')}`);
  if (dsa.signingLimitInr != null) {
    if (inv.currency === 'INR') add('dsa_limit', 'Invoice is within the signer\'s limit', Number(inv.invoiceValue) <= Number(dsa.signingLimitInr), `Limit INR ${dsa.signingLimitInr}, invoice INR ${inv.invoiceValue}`);
    else add('dsa_limit', 'Signing limit (INR) not compared to a foreign-currency invoice', true, `Limit INR ${dsa.signingLimitInr}; invoice in ${inv.currency}. The bank must apply its own rate.`, true);
  }

  if (sb) {
    const refs = (sb.invoiceRefs || []).map((r) => r.invoiceNumber);
    add('sb_links_invoice', 'Shipping bill refers to this invoice', refs.includes(inv.invoiceNumber), `Shipping bill ${sb.shippingBillNumber} lists: ${refs.join(', ')}`);
    const done = ['let_export_order', 'egm_filed'].includes(sb.stage);
    add('sb_stage', 'Goods cleared for export by Customs', done, `Customs stage: ${String(sb.stage).replace(/_/g, ' ')}${done ? '' : ' (a filed shipping bill is not completed export)'}`, !done);
  } else if (requireShipping) add('sb_present', 'Shipping bill presented', false, 'Required but not presented');
  else add('sb_present', 'Shipping bill', true, 'Not requested (pre-shipment financing)', true);

  // notes the issuer has on record, whether or not the exporter shared them
  const reg = vc.invoice.registry;
  if (reg) {
    const live = (reg.notes || []).filter((n) => n.status === 'active');
    const net = live.reduce((s, n) => s + (n.type === 'CreditNoteCredential' ? -n.amount : n.amount), Number(inv.invoiceValue));
    add('notes', 'Credit and debit notes on record', true,
      live.length ? `${live.length} note(s) raised: ${live.map((n) => `${n.type === 'CreditNoteCredential' ? 'credit' : 'debit'} ${n.noteNumber} ${n.currency} ${n.amount}`).join(', ')}. Net invoice value ${inv.currency} ${Math.round(net * 100) / 100} (derived).` : 'None raised against this invoice',
      live.length > 0);
  }
  return out;
}

export async function receiveNotice(id, body) {
  const r = await db.one('select * from verifier_requests where id=$1', [id]);
  if (!r) throw notFound('Request not found');
  const p = parseJwt(body.notice);
  const kid = p.header.kid;
  const pub = await resolveKey(kid);
  if (!verifyJwtSignature(p, pub.publicJwk)) throw bad('Notice signature invalid', 'bad_notice');
  const walletDid = r.result?.walletDid;
  if (!walletDid || p.payload.iss !== walletDid) throw bad('Notice is not from the wallet that presented', 'bad_notice');
  const pqCheck = await verifyCompanion(body.notice, body.notice_pq || null, { expectDid: walletDid });
  if (!pqCheck.ok) throw bad(pqCheck.detail, 'bad_notice');
  const result = r.result || {};
  result.events = [...(result.events || []), { at: new Date().toISOString(), event: p.payload.event, status: p.payload.status, type: p.payload.type, jti: p.payload.jti, message: p.payload.message, postQuantum: pqCheck.present ? pqCheck.alg : null }];
  if (p.payload.event === 'consent.revoked' && result.consent) result.consent.revoked = true;
  await db.query('update verifier_requests set result=$2::jsonb where id=$1', [id, j(result)]);
  return { ok: true };
}

export const getRequest = (id) => db.one('select * from verifier_requests where id=$1', [id]);
export const listRequests = (verifierId) => db.query('select id, purpose, status, created_at, expires_at, result from verifier_requests where verifier_id=$1 order by created_at desc limit 50', [verifierId]);
