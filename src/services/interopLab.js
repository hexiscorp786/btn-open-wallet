import { typeForVct } from '../lib/vct.js';
import { config } from '../config.js';
import { bad } from '../lib/util.js';
import { getJson } from '../lib/safefetch.js';
import { FORMATS } from '../lib/formats.js';
import { typeFromDoctype } from '../lib/mdoc.js';
import { getType } from './credentialTypes.js';
import { fetchRequestObject, walletMetadata } from './presentations.js';

// ----------------------------------------------------------------------------
// Interop Lab: what BTN Open Wallet works with, and a checker for another issuer or verifier.
// ----------------------------------------------------------------------------

const Y = 'yes'; const P = 'partly'; const N = 'no';
export function profiles() {
  return [
    { id: 'haip', name: 'OpenID4VC High Assurance Interoperability Profile (HAIP 1.0)', who: 'EU Digital Identity Wallets, ISO mdoc and SD-JWT VC ecosystems', status: P,
      have: 'SD-JWT VC and ISO mdoc, ES256, x5c issuer keys, PAR + PKCE, DPoP, wallet attestation, nonce endpoint, Token Status List, DCQL, x509_san_dns / x509_hash, encrypted answers', missing: 'Hardware key attestation (needs a phone app), EU trusted lists, OIDF conformance run' },
    { id: 'eudi', name: 'EU Architecture and Reference Framework (EUDI wallet, relying parties)', who: 'EU member-state wallets and verifiers', status: P,
      have: 'OpenID4VCI 1.0 and OpenID4VP 1.0 with eudi-openid4vp:// and haip:// links, mdoc session transcript, SD-JWT VC type metadata', missing: 'PID and EU registration / access certificates (governance, not code); proximity (Bluetooth) needs a native app' },
    { id: 'diip', name: 'Decentralized Identity Interop Profile (DIIP v4)', who: 'European business wallets (DIIP / FIDES community)', status: Y,
      have: 'SD-JWT VC + W3C VC 2.0 (JOSE), did:jwk / did:web / did:key, OpenID4VCI pre-authorised code with PIN, OpenID4VP with DCQL, Token Status List and Bitstring Status List', missing: '' },
    { id: 'india', name: 'India Stack: MOSIP Inji, Sunbird RC, CREDEBL-style issuers', who: 'National and state credential platforms in India', status: P,
      have: 'JSON-LD credentials with Ed25519Signature2020 and eddsa-rdfc-2022 (RDF canonicalisation), multibase keys, OpenID4VCI with ldp_vc, Presentation Exchange 2.0 for older verifiers', missing: 'Issuer-specific JSON-LD contexts must be allowed (JSONLD_CONTEXT_ALLOWLIST); RSA / secp256k1 suites not supported' },
    { id: 'untp', name: 'UN Transparency Protocol (UNTP)', who: 'Cross-border trade: identity anchors, traceability events', status: P,
      have: 'Digital Identity Anchor, Digital Traceability Event, identity resolver (linkset)', missing: 'Digital Product Passport, Conformity Credential' },
    { id: 'vcapi', name: 'W3C VC API (REST)', who: 'Back-office systems and web apps that do not speak OpenID4VC', status: Y,
      have: '/vc-api/credentials/verify, /presentations/verify, /credentials/issue, /credentials/status', missing: '' },
    { id: 'webapps', name: 'Websites and web apps (plugins)', who: 'Any bank, marketplace, ERP or portal', status: Y,
      have: 'Web SDK and web components (Digital Credentials API, wallet-app links, pop-up, QR); connected-app / AI-agent API with scoped tokens, human approval and signed webhooks', missing: '' },
    { id: 'pqc', name: 'Post-quantum cryptography (NIST FIPS 203 / 204 / 205)', who: 'Long-lived trade records, CNSA 2.0 / NIST IR 8547 migration', status: P,
      have: 'ML-DSA companion signatures, credential anchors, ML-DSA + SLH-DSA registry checkpoints, ML-KEM encryption (X-Wing and P-256/P-384 hybrids), hybrid ML-KEM TLS, CBOM, national profiles (PQ_PROFILE)', missing: 'Post-quantum credential formats themselves (waiting for IETF / ISO)' },
    { id: 'pe', name: 'Older OpenID4VP drafts (DIF Presentation Exchange 2.0)', who: 'Verifiers built before OpenID4VP 1.0', status: P,
      have: 'presentation_definition / presentation_submission (common subset)', missing: 'submission_requirements' },
    { id: 'webuild', name: 'WE BUILD (EU Large Scale Pilot for European Business Wallets)', who: 'EU business wallets, eInvoicing (SC5), registers, QTSPs', status: P,
      have: '15 WE BUILD attestation types with their own vct (EBWOID, eInvoice, payment terms, VAT, IBAN, UBO ...), eInvoice integrity rules IR-EI-01..09, credential offer endpoint + automation rules, BTN Directory (identifier to wallet), mutual identification (verifier_info: registration_cert, ebwoid, ebw_wallet_unit), RP registration certificates with over-asking checks, ETSI TS 119 602 LoTE, AuthZEN trust evaluation, registered delivery with ETSI EN 319 522-style evidence, pairwise sign-in, self-issued attestations, TS11-shaped catalogue',
      missing: 'Qualified services (QEAA, QERDS) and EU trusted lists are governance, not code; EUID only through EBWOID; ETSI evidence URIs in the BTN namespace until confirmed' },
    { id: 'didcomm', name: 'DIDComm v2, Hyperledger Aries, AnonCreds', who: 'Indy / Aries ecosystems', status: N,
      have: '', missing: 'A different protocol family, not used by OpenID4VC, EU wallets or Inji. Bridge only if a partner needs it.' },
  ];
}

export const CROSS_CHECKS = [
  ['ISO mdoc', '@auth0/mdl', 'both directions: issue + DeviceResponse with the OpenID4VP session transcript'],
  ['IETF SD-JWT VC', '@sd-jwt/sd-jwt-vc (OpenWallet Foundation)', 'both directions, with key binding'],
  ['eddsa-jcs-2022', 'Digital Bazaar data-integrity', 'both directions'],
  ['eddsa-rdfc-2022', 'Digital Bazaar data-integrity', 'both directions (RDF canonicalisation)'],
  ['Ed25519Signature2020', 'Digital Bazaar ed25519-signature-2020 (used by Inji, Sunbird RC)', 'both directions'],
];

export function overview() {
  return { profiles: profiles(), crossChecks: CROSS_CHECKS, wallet: walletMetadata(), sdk: `${config.origin}/sdk/btn-wallet.js`, vcApi: `${config.origin}/vc-api` };
}

// ---------------------------------------------------------------- check another issuer
async function wellKnown(base, name) {
  const u = new URL(base);
  const insert = `${u.origin}/.well-known/${name}${u.pathname === '/' ? '' : u.pathname.replace(/\/+$/, '')}`;
  try { return { url: insert, doc: await getJson(insert) }; } catch { const legacy = `${base.replace(/\/+$/, '')}/.well-known/${name}`; return { url: legacy, doc: await getJson(legacy) }; }
}
const typeOfConf = (id, c) => (c.vct ? typeForVct(c.vct) : c.doctype ? typeFromDoctype(c.doctype) : (c.credential_definition?.type || []).filter((t) => t !== 'VerifiableCredential').pop() || id.split('.')[0]);

export async function checkIssuer(input) {
  let url = String(input || '').trim();
  if (!url) throw bad('Give the issuer address (credential_issuer) or a credential offer link', 'bad_request');
  // an offer link: take its credential_issuer
  if (/credential_offer/.test(url)) {
    const u = new URL(/^https?:/.test(url) ? url : url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, 'https://x.invalid/'));
    let offer;
    try { offer = u.searchParams.get('credential_offer') ? JSON.parse(u.searchParams.get('credential_offer')) : await getJson(u.searchParams.get('credential_offer_uri')); }
    catch (e) { throw bad(`The offer could not be read (it may be used or expired): ${e.message}`, 'bad_offer'); }
    url = offer.credential_issuer;
  }
  const findings = [];
  const add = (ok, label, detail, warn = false) => findings.push({ ok, warn, label, detail });
  let meta;
  try { meta = await wellKnown(url, 'openid-credential-issuer'); } catch (e) { add(false, 'Credential issuer metadata', `Not found: ${e.message}`); return { issuer: url, findings, verdict: 'no', configurations: [] }; }
  const m = meta.doc;
  add(m.credential_issuer === url, 'Issuer metadata matches the address', m.credential_issuer === url ? meta.url : `metadata says ${m.credential_issuer}`);
  const asBase = m.authorization_servers?.[0] || url;
  let as = null;
  try { as = (await wellKnown(asBase, 'oauth-authorization-server')).doc; } catch { try { as = (await wellKnown(asBase, 'openid-configuration')).doc; } catch { /* none */ } }
  add(!!as || !!m.token_endpoint, 'Authorization server metadata', as ? `${asBase}` : m.token_endpoint ? 'Only a token endpoint in the issuer metadata (older draft)' : 'not found');
  const grants = as?.grant_types_supported || [];
  add(true, 'Grants', grants.length ? grants.join(', ') : 'not stated (pre-authorised code assumed)', !grants.length);
  if (as) {
    add(true, 'PAR and PKCE', `${as.pushed_authorization_request_endpoint ? 'PAR' : 'no PAR'}, ${(as.code_challenge_methods_supported || []).includes('S256') ? 'PKCE S256' : 'no PKCE stated'}`, !as.pushed_authorization_request_endpoint);
    add(true, 'DPoP', (as.dpop_signing_alg_values_supported || []).join(', ') || 'not used (bearer tokens)', !as.dpop_signing_alg_values_supported);
    add(true, 'Wallet attestation', (as.token_endpoint_auth_methods_supported || []).includes('attest_jwt_client_auth') ? 'asked for; BTN sends its wallet-provider attestation' : 'not asked for');
  }
  add(true, 'Nonce endpoint', m.nonce_endpoint || 'none (c_nonce from the token response, older draft)', !m.nonce_endpoint);
  const configurations = [];
  for (const [id, c] of Object.entries(m.credential_configurations_supported || {})) {
    const type = typeOfConf(id, c);
    const fmtOk = FORMATS.includes(c.format);
    const known = !!(await getType(type).catch(() => null));
    const proofs = Object.keys(c.proof_types_supported || {});
    const reasons = [];
    if (!fmtOk) reasons.push(`format ${c.format} is not supported`);
    if (!known) reasons.push(`type ${type} is not registered here (an administrator can register its schema)`);
    if (proofs.length && !proofs.includes('jwt')) reasons.push(`proof types ${proofs.join(', ')} (BTN sends jwt proofs)`);
    configurations.push({ id, format: c.format, type, canReceive: reasons.length === 0, reasons });
  }
  const any = configurations.some((c) => c.canReceive);
  const fmtOnly = configurations.some((c) => FORMATS.includes(c.format));
  return { issuer: url, name: m.display?.[0]?.name || null, findings, configurations, verdict: any ? 'yes' : fmtOnly ? 'partly' : 'no' };
}

// ---------------------------------------------------------------- check another verifier's request (read only, nothing is sent)
export async function checkRequest(input) {
  const findings = [];
  const add = (ok, label, detail, warn = false) => findings.push({ ok, warn, label, detail });
  let q;
  try { q = (await fetchRequestObject(input)).request; } catch (e) {
    add(false, 'Request can be read and its verifier checked', e.message);
    return { findings, verdict: 'no', queries: [] };
  }
  add(true, 'Request can be read and its verifier checked', q.trustNote || q.client_id);
  add(q.verifiedIdentity, 'Verifier proved who it is', q.verifiedIdentity ? q.audience : 'unsigned (redirect_uri): the holder sees a warning', !q.verifiedIdentity);
  add(true, 'Answer channel', `${q.response_mode || 'direct_post'}${q.response_mode === 'direct_post.jwt' ? ' (encrypted)' : ''} to ${q.response_uri}`);
  add(true, 'Query language', q.siop ? 'SIOPv2 sign-in (no credentials)' : q.legacyPE ? 'DIF Presentation Exchange 2.0 (older)' : 'DCQL (OpenID4VP 1.0)', q.legacyPE);
  if (q.transactionData.length) add(true, 'Transaction data', `${q.transactionData.length} item(s) to sign (needs an SD-JWT credential)`);
  const queries = [];
  for (const g of q.groups) {
    const alts = [];
    for (const a of g.alternatives) {
      const reasons = [];
      if (a.format && !FORMATS.includes(a.format)) reasons.push(`format ${a.format} is not supported`);
      if (a.type && !(await getType(a.type).catch(() => null))) reasons.push(`type ${a.type} is not registered here`);
      alts.push({ id: a.id, format: a.format, type: a.type, claims: a.claims.map((c) => c.name), canAnswer: reasons.length === 0, reasons });
    }
    queries.push({ id: g.group, required: g.required, alternatives: alts, canAnswer: alts.some((x) => x.canAnswer) });
  }
  const ok = q.siop || queries.filter((x) => x.required).every((x) => x.canAnswer);
  return { verifier: q.client_name || q.client_id, findings, queries, verdict: ok ? 'yes' : queries.some((x) => x.canAnswer) ? 'partly' : 'no' };
}

// ---------------------------------------------------------------- WE BUILD interop test bed (wp4-interop-test-bed) self-check
export async function webuildConformance() {
  const { TEST_BED } = await import('./webuild.js');
  const { listIssuers, issuerMetadata, authServerMetadata } = await import('./issuer.js');
  const iss = (await listIssuers())[0];
  const meta = iss ? await issuerMetadata(iss.slug) : null;
  const as = iss ? await authServerMetadata(iss.slug) : null;
  const confs = Object.values(meta?.credential_configurations_supported || {});
  const w = walletMetadata();
  const has = {
    oid4vci_auth_code: !!as?.pushed_authorization_request_endpoint && (as?.grant_types_supported || []).includes('authorization_code') && (as?.code_challenge_methods_supported || []).includes('S256'),
    oid4vci_pre_auth: (as?.grant_types_supported || []).includes('urn:ietf:params:oauth:grant-type:pre-authorized_code'),
    oid4vci_tx_code: (as?.grant_types_supported || []).includes('urn:ietf:params:oauth:grant-type:pre-authorized_code'),
    mdoc: confs.some((c) => c.format === 'mso_mdoc') && !!w.vp_formats_supported?.mso_mdoc,
    oid4vp_x509: ['x509_san_dns', 'x509_hash'].every((p) => w.client_id_prefixes_supported.includes(p)) && w.response_modes_supported.includes('direct_post.jwt'),
    oid4vp_did: w.client_id_prefixes_supported.includes('decentralized_identifier'),
    dcql: true, transaction_data: true,
  };
  return { source: 'https://github.com/webuild-consortium/wp4-interop-test-bed (test-suite-we-build-v1)',
    note: 'Self-check of the capabilities each test case needs. The automated tests in this repository run these flows end to end. Formal results come from running the WE BUILD ITB against a deployed instance.',
    cases: TEST_BED.map(([id, name, how, need]) => ({ id, name, how, ready: !!has[need] })) };
}
