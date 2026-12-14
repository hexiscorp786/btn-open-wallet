import crypto from 'node:crypto';
import { X509Certificate } from 'node:crypto';
import { db } from '../db.js';
import { config } from '../config.js';
import { bad, nowSec, iso } from '../lib/util.js';
import { thumbprint, publicOnly, isKem } from '../lib/jose.js';
import { canonicalize } from '../lib/jose.js';
import { listKeys, getSigner, ensureKey } from '../lib/keystore.js';
import { resolveDid } from '../lib/did.js';
import { decrypt } from '../lib/crypto.js';
import { hybridSignJwt } from '../lib/pq.js';
import { vctFor } from '../lib/vct.js';
import { doctypeFor } from '../lib/mdoc.js';
import { isTrusted } from './trust.js';
import { trustAnchorDid } from './trustProtocols.js';
import { providerDid } from './walletProvider.js';

// ----------------------------------------------------------------------------
// Things borrowed from the WE BUILD consortium (EU Large Scale Pilot for European Business Wallets):
//   - business identifier schemes (ISO 6523) and the identifiers a wallet can prove it owns
//   - eInvoice attestation integrity rules IR-EI-01..09 (SC5 rulebook)
//   - credential catalogue in the shape of EUDI TS11, with TrustAuthority (incl. OpenID Federation trust marks)
//   - List of Trusted Entities (ETSI TS 119 602 LoTE, JSON binding)
//   - trust evaluation over AuthZEN (draft-johansson-authzen-trust)
// ----------------------------------------------------------------------------

// ---------------------------------------------------------------- identifiers
const B36 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
function gstinOk(g) {
  if (!/^[0-9]{2}[A-Z0-9]{13}$/.test(g)) return false;
  let s = 0;
  for (let i = 0; i < 14; i++) { const p = B36.indexOf(g[i]) * (i % 2 ? 2 : 1); s += Math.floor(p / 36) + (p % 36); }
  return B36[(36 - (s % 36)) % 36] === g[14];
}
function leiOk(l) {
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(l)) return false;
  let r = 0;
  for (const ch of l) { const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch; for (const d of v) r = (r * 10 + Number(d)) % 97; }
  return r === 1;
}
// icd = ISO/IEC 6523 International Code Designator, where one exists (used by Peppol and WE BUILD for party ids)
export const SCHEMES = {
  IEC: { name: 'Importer-Exporter Code (DGFT, India)', icd: null, check: (v) => /^[A-Z0-9]{10}$/.test(v), proof: [['IECDIACredential', 'iec'], ['DigitalIdentityAnchor', 'registeredId']] },
  GSTIN: { name: 'GST Identification Number (India)', icd: null, check: gstinOk, proof: [['IECDIACredential', 'gstin']] },
  LEI: { name: 'Legal Entity Identifier (ISO 17442)', icd: '0199', check: leiOk, proof: [] },
  EUID: { name: 'European Unique Identifier (EU business registers)', icd: null, check: (v) => /^[A-Z]{2}[A-Z0-9]{1,20}\.[A-Za-z0-9.-]{1,60}$/.test(v), proof: [['EBWOIDCredential', 'euid']] },
  DUNS: { name: 'D-U-N-S number', icd: '0060', check: (v) => /^[0-9]{9}$/.test(v), proof: [['DUNSAttestation', 'duns_number']] },
};
export function normaliseId(scheme, value) {
  const s = SCHEMES[String(scheme || '').toUpperCase()];
  if (!s) throw bad(`Unknown identifier scheme. Use one of: ${Object.keys(SCHEMES).join(', ')}`, 'bad_scheme');
  const v = String(value || '').trim().toUpperCase().replace(/\s+/g, '');
  const ok = String(scheme).toUpperCase() === 'EUID' ? SCHEMES.EUID.check(String(value || '').trim()) : s.check(v);
  if (!ok) throw bad(`That is not a valid ${s.name}`, 'bad_identifier');
  return { scheme: String(scheme).toUpperCase(), identifier: String(scheme).toUpperCase() === 'EUID' ? String(value).trim() : v };
}

// Every identifier this wallet can PROVE, from valid credentials it holds. {scheme: {value, credentialId, type}}
export async function walletIdentifiers(walletId) {
  const rows = await db.query("select id, type, claims_enc from credentials where wallet_id=$1 and status='valid' and is_current order by created_at desc", [walletId]);
  const out = {};
  for (const r of rows) {
    let claims;
    try { claims = JSON.parse(decrypt(r.claims_enc)); } catch { continue; }
    for (const [scheme, s] of Object.entries(SCHEMES)) {
      for (const [type, path] of s.proof) {
        if (r.type !== type || out[scheme]) continue;
        const v = claims[path];
        if (typeof v === 'string' && v) out[scheme] = { value: scheme === 'EUID' ? v : v.toUpperCase(), credentialId: r.id, type };
      }
    }
    if (r.type === 'VATIDAttestation' && !out.VAT) {
      const vat = claims.VAT_registered_unit?.vat_id || claims.VAT_registered_unit?.identifier || null;
      if (vat) out.VAT = { value: String(vat), credentialId: r.id, type: r.type };
    }
  }
  return out;
}

// ---------------------------------------------------------------- eInvoice integrity rules (WE BUILD SC5)
// money as integer minor units without floating point
function toMinor(s) {
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(String(s ?? ''));
  if (!m) return null;
  const frac = (m[3] || '').padEnd(6, '0').slice(0, 6);
  return (m[1] ? -1n : 1n) * (BigInt(m[2]) * 1000000n + BigInt(frac));
}
export function hashDocument(bytes) {
  return `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;
}
// Candidate canonical forms. The rulebook leaves canonicalisation OPEN; we accept the exact bytes, and for a JSON
// invoice its RFC 8785 (JCS) form, and report which one matched.
function documentHashes(bytes) {
  const out = [{ how: 'exact bytes', hash: hashDocument(bytes) }];
  try { out.push({ how: 'JSON canonical form (RFC 8785)', hash: hashDocument(Buffer.from(canonicalize(JSON.parse(bytes.toString('utf8'))))) }); } catch { /* not JSON */ }
  return out;
}

/**
 * Apply IR-EI-01..09 to an eInvoice attestation.
 * subject: the attestation's claims; document: Buffer of the invoice (optional); receiver: identifiers of the receiving wallet;
 * baseOk: did the base verification pass (signature, trust, status) — IR-EI-02; walletId: for the duplicate check (IR-EI-04).
 */
export async function einvoiceChecks({ subject, document = null, receiver = {}, baseOk = null, walletId = null, jti = null }) {
  const c = [];
  const add = (id, label, ok, detail, warn = false) => c.push({ id, label, ok, warn, detail });
  const s = subject || {};
  // IR-EI-01 buyer = receiving wallet's identity
  const buyerIds = [s.buyer?.identifier?.euid, s.buyer?.identifier?.lei, s.buyer?.identifier?.tax, s.buyer?.vat, s.buyer?.identifier?.duns].filter(Boolean).map(String);
  const mine = Object.values(receiver).map((x) => String(x.value ?? x).toUpperCase());
  if (!s.buyer) add('IR-EI-01', 'Invoice is addressed to this business', true, 'The attestation names no buyer (optional in the rulebook)', true);
  else if (!mine.length) add('IR-EI-01', 'Invoice is addressed to this business', true, 'This wallet holds no identity credential to compare with', true);
  else {
    const hit = buyerIds.find((b) => mine.includes(b.toUpperCase()));
    add('IR-EI-01', 'Invoice is addressed to this business', !!hit, hit ? `Buyer identifier ${hit} matches this wallet` : `Buyer identifiers ${buyerIds.join(', ')} do not match this wallet`);
  }
  // IR-EI-02 signature, trust, status
  if (baseOk !== null) add('IR-EI-02', 'Seller signature valid and key trusted', !!baseOk, baseOk ? 'Base verification passed' : 'Base verification failed (see the checks above)');
  // IR-EI-03 hash binding
  if (!document) add('IR-EI-03', 'Invoice document matches invoicePayloadHash', true, 'No invoice document supplied, so the hash was not recomputed', true);
  else {
    const want = String(s.invoicePayloadHash || '').toLowerCase();
    const got = documentHashes(document);
    const m = got.find((g) => g.hash === want);
    add('IR-EI-03', 'Invoice document matches invoicePayloadHash', !!m, m ? `${want.slice(0, 20)}… matches (${m.how})` : `Document hash ${got[0].hash.slice(0, 20)}… does not match ${want.slice(0, 20) || '(none)'}…`);
  }
  // IR-EI-04 unique invoice number per seller
  if (!s.invoiceNumber) add('IR-EI-04', 'Invoice number present and not a duplicate', false, 'invoiceNumber is missing');
  else if (walletId) {
    const dup = await db.query(`select c.id, c.jti from credentials c join credential_refs r on r.credential_id=c.id
      where c.wallet_id=$1 and c.type='EInvoiceAttestation' and r.ref_key='invoiceNumber' and r.ref_value=$2 and c.jti<>coalesce($3,'')`, [walletId, String(s.invoiceNumber), jti]);
    const sameSeller = [];
    for (const d of dup) {
      const row = await db.one('select claims_enc from credentials where id=$1', [d.id]);
      const other = JSON.parse(decrypt(row.claims_enc));
      if (other.seller?.identifier?.euid === s.seller?.identifier?.euid && (other.invoiceLifecycleStatus || 'active') === (s.invoiceLifecycleStatus || 'active')) sameSeller.push(d.jti);
    }
    add('IR-EI-04', 'Invoice number present and not a duplicate', !sameSeller.length, sameSeller.length ? `Quarantine: invoice ${s.invoiceNumber} from this seller is already held (${sameSeller.length})` : `Invoice ${s.invoiceNumber} is not a duplicate`);
  } else add('IR-EI-04', 'Invoice number present and not a duplicate', true, `Invoice ${s.invoiceNumber}`);
  // IR-EI-05 dates plausible
  const issue = Date.parse(s.issueDate);
  const future = issue > Date.now() + 86400000;
  add('IR-EI-05', 'Issue date is plausible', !!s.issueDate && !Number.isNaN(issue) && !future, !s.issueDate ? 'issueDate is missing' : future ? `Issue date ${s.issueDate} is in the future` : `Issued ${s.issueDate}`);
  // IR-EI-06 parties in the attestation = parties in the invoice
  if (!document) add('IR-EI-06', 'Seller and buyer match the invoice document', true, 'No invoice document supplied', true);
  else {
    const text = document.toString('utf8');
    const want = [s.seller?.identifier?.euid, s.seller?.vat, s.buyer?.vat].filter(Boolean).map(String);
    const missing = want.filter((x) => !text.includes(x));
    add('IR-EI-06', 'Seller and buyer match the invoice document', !missing.length, missing.length ? `Not found in the invoice: ${missing.join(', ')}` : `Found ${want.join(', ')} in the invoice`);
  }
  // IR-EI-07 VAT arithmetic
  if (Array.isArray(s.taxSubtotal) && s.taxSubtotal.length) {
    const sum = s.taxSubtotal.reduce((a, t) => (a === null || toMinor(t.taxAmount) === null ? null : a + toMinor(t.taxAmount)), 0n);
    const total = toMinor(s.invoiceTotalVatAmount);
    add('IR-EI-07', 'VAT total equals the sum of the VAT breakdown', sum !== null && sum === total, sum === null ? 'A taxAmount is not a valid amount' : sum === total ? `${s.invoiceTotalVatAmount} = sum of ${s.taxSubtotal.length} line(s)` : `invoiceTotalVatAmount ${s.invoiceTotalVatAmount} ≠ sum of breakdown`);
  } else add('IR-EI-07', 'VAT total equals the sum of the VAT breakdown', true, 'No VAT breakdown (taxSubtotal) given', true);
  // IR-EI-08 evidence integrity-bound
  const ev = Array.isArray(s.evidenceReferences) ? s.evidenceReferences : [];
  const unbound = ev.filter((e) => !/^sha256:[0-9a-fA-F]{64}$/.test(String(e.evidenceHash || '')));
  add('IR-EI-08', 'Supporting evidence is integrity-bound', !unbound.length, !ev.length ? 'No evidence referenced' : unbound.length ? `${unbound.length} evidence item(s) have no sha256 hash` : `${ev.length} evidence item(s), each with a hash (fetch and compare before relying on them)`, !ev.length || !unbound.length);
  // IR-EI-09 lifecycle
  const st = s.invoiceLifecycleStatus || 'active';
  if (st === 'active') add('IR-EI-09', 'Correction lifecycle is well formed', true, 'Original invoice (active)');
  else {
    const ref = s.precedingInvoiceReference;
    let found = false;
    if (ref && walletId) found = !!(await db.one("select c.id from credentials c join credential_refs r on r.credential_id=c.id where c.wallet_id=$1 and c.type='EInvoiceAttestation' and r.ref_key='invoiceNumber' and r.ref_value=$2 limit 1", [walletId, String(ref)]));
    add('IR-EI-09', 'Correction lifecycle is well formed', !!ref, !ref ? `Status ${st} needs precedingInvoiceReference` : found ? `${st}: refers to invoice ${ref}, which this wallet holds` : `${st}: refers to invoice ${ref} (not held here)`, !!ref && !found);
  }
  return { ok: c.every((x) => x.ok), quarantine: c.some((x) => !x.ok && ['IR-EI-03', 'IR-EI-04', 'IR-EI-05', 'IR-EI-07'].includes(x.id)), checks: c };
}

// ---------------------------------------------------------------- credential catalogue (EUDI TS11 shape)
const FORMATS = ['dc+sd-jwt', 'vc+sd-jwt', 'mso_mdoc', 'jwt_vc_json', 'ldp_vc'];
export async function catalogue() {
  const types = await db.query('select * from credential_types where active order by ecosystem, display_name');
  const trust = await db.query("select issuer_did, issuer_name, credential_type from trust_registry where status='active'");
  const schemes = types.map((t) => ({
    id: vctFor(t.type), type: t.type, name: t.display_name, description: t.description, ecosystem: t.ecosystem,
    legalCategory: t.legal_category || 'non-qualified-EAA', selfIssuable: !!t.self_issuable,
    formats: FORMATS.map((f) => ({ format: f, ...(f.includes('sd-jwt') ? { vct: vctFor(t.type) } : f === 'mso_mdoc' ? { doctype: doctypeFor(t.type) } : { type: ['VerifiableCredential', t.type] }) })),
    rulebookURI: t.rulebook_url || `${config.origin}/docs/credential-types#${t.type}`,
    schemaURI: `${config.origin}/catalogue/schemes/${t.type}/schema`, typeMetadataURI: `${config.origin}/vct/${t.type}`,
    attributes: Object.entries(t.subject_schema?.properties || {}).filter(([k]) => k !== 'id').map(([k, p]) => ({ name: k, type: p.type || (p.$ref ? 'object' : 'any'), selectivelyDisclosable: (t.sd_claims || []).includes(k), mandatory: (t.subject_schema?.required || []).includes(k) })),
    trustedAuthorities: [
      { frameworkType: 'etsi_tl', value: `${config.origin}/trust/lote.json`, isLOTE: true },
      { frameworkType: 'openid_federation', value: config.origin, trustMarkId: `${config.origin}/trust-marks/issuer/${t.type}`, trustMarkIssuers: [config.origin] },
      { frameworkType: 'authzen', value: `${config.origin}/trust/evaluation` },
    ],
    issuers: trust.filter((x) => x.credential_type === t.type).map((x) => ({ id: x.issuer_did, name: x.issuer_name })),
  }));
  return { catalogue: 'BTN credential catalogue', profile: 'EUDI TS11-shaped, with WE BUILD TrustAuthority extension (trustMarkId, trustMarkIssuers)', updated: iso(), schemes };
}

// ---------------------------------------------------------------- List of Trusted Entities (ETSI TS 119 602, JSON)
const ml = (value) => [{ lang: 'en', value }];
const uri = (uriValue) => ({ lang: 'en', uriValue });
let loteSeq = 0;
async function keyIdentity(did) {
  const keys = (await listKeys(did)).filter((k) => !isKem(k.public_jwk.alg));
  return { PublicKeyValues: keys.map((k) => ({ ...publicOnly(k.public_jwk), kid: k.did_url })), OtherIds: [did] };
}
export async function lote() {
  const rows = await db.query("select issuer_did, issuer_name, credential_type, status, created_at from trust_registry order by issuer_name, credential_type");
  const byIssuer = new Map();
  for (const r of rows) { if (!byIssuer.has(r.issuer_did)) byIssuer.set(r.issuer_did, []); byIssuer.get(r.issuer_did).push(r); }
  const entities = [];
  for (const [did, list] of byIssuer) {
    entities.push({
      TrustedEntityInformation: { TEName: ml(list[0].issuer_name), TETradeName: ml(did), TEInformationURI: [uri(`${config.origin}/trust/issuers/${encodeURIComponent(did)}`)] },
      TrustedEntityServices: list.map((r) => ({ ServiceInformation: {
        ServiceTypeIdentifier: `${config.origin}/ns/lote/SvcType/EAA/Issuance`, ServiceName: ml(`${list[0].issuer_name}: ${r.credential_type}`),
        ServiceDigitalIdentity: null, ServiceStatus: `${config.origin}/ns/lote/SvcStatus/${r.status === 'active' ? 'granted' : r.status}`, StatusStartingTime: iso(r.created_at),
        ServiceInformationExtensions: [{ AuthorisedAttestationTypes: [{ type: r.credential_type, vct: vctFor(r.credential_type) }] }] } })),
    });
  }
  for (const e of entities) {
    const id = await keyIdentity(e.TrustedEntityInformation.TETradeName[0].value);
    for (const s of e.TrustedEntityServices) s.ServiceInformation.ServiceDigitalIdentity = id;
  }
  // the platform's own trust services: registrar of relying parties, trust evaluation (AuthZEN), wallet provider
  const self = {
    TrustedEntityInformation: { TEName: ml('BTN trust services (test)'), TETradeName: ml(trustAnchorDid()), TEInformationURI: [uri(config.origin)] },
    TrustedEntityServices: [
      { ServiceInformation: { ServiceTypeIdentifier: 'http://uri.etsi.org/19602/SvcType/WRPRC/Issuance', ServiceName: ml('Relying party registration certificates'), ServiceDigitalIdentity: await keyIdentity(trustAnchorDid()), ServiceSupplyPoints: [uri(`${config.origin}/registrar`)] } },
      { ServiceInformation: { ServiceTypeIdentifier: 'http://uri.etsi.org/19602/SvcType/Register', ServiceName: ml('Trust evaluation (AuthZEN)'), ServiceDigitalIdentity: await keyIdentity(trustAnchorDid()), ServiceSupplyPoints: [uri(`${config.origin}/trust/evaluation`)] } },
      { ServiceInformation: { ServiceTypeIdentifier: 'http://uri.etsi.org/19602/SvcType/WalletSolution/Issuance', ServiceName: ml('BTN Open Wallet unit attestations'), ServiceDigitalIdentity: await keyIdentity(providerDid()) } },
    ],
  };
  const issued = new Date();
  return { LoTE: {
    ListAndSchemeInformation: {
      LoTEVersionIdentifier: 1, LoTESequenceNumber: ++loteSeq, LoTEType: `${config.origin}/ns/lote/LoTEType/BTNTrustedIssuersList`,
      SchemeOperatorName: ml('BTN Open Wallet trust registry'), SchemeOperatorAddress: { SchemeOperatorElectronicAddress: [uri(config.origin)] },
      SchemeName: ml('BTN trusted issuers and trust services'), SchemeInformationURI: [uri(`${config.origin}/docs/trust`)],
      StatusDeterminationApproach: `${config.origin}/ns/lote/StatusDetn/registry`, SchemeTypeCommunityRules: [uri(`${config.origin}/ns/lote/schemerules`)], SchemeTerritory: 'IN',
      ListIssueDateTime: iso(issued), NextUpdate: iso(issued.getTime() + 86400000), DistributionPoints: [`${config.origin}/trust/lote.json`, `${config.origin}/trust/lote.jwt`],
    },
    TrustedEntitiesList: [...entities, self],
  } };
}
// Signed form: JWS by the trust anchor, with a quantum-safe companion signature.
export async function loteSigned() {
  return hybridSignJwt(trustAnchorDid(), { typ: 'lote+jwt' }, { iss: trustAnchorDid(), iat: nowSec(), ...(await lote()) });
}

// ---------------------------------------------------------------- AuthZEN trust evaluation (draft-johansson-authzen-trust)
export const ROLE_ISSUER = () => `${config.origin}/ns/roles/eaa-issuer-key`;
export const ROLE_WALLET_PROVIDER = 'http://ec.europa.eu/NS/wallet-provider';
export function authzenMetadata() {
  return { policy_decision_point: config.origin, access_evaluation_endpoint: `${config.origin}/trust/evaluation`,
    actions: [ROLE_ISSUER(), `${ROLE_ISSUER()}/<CredentialType>`, ROLE_WALLET_PROVIDER, 'https://webuild-consortium.eu/ns/eaa-issuer-key'],
    signed_decisions: { iss: trustAnchorDid(), typ: 'authzen-decision+jwt' } };
}
function keyFrom(resource) {
  if (resource.type === 'jwk' && resource.key) return publicOnly(resource.key);
  if (resource.type === 'x5c' && Array.isArray(resource.key) && resource.key[0]) {
    const cert = new X509Certificate(Buffer.from(resource.key[0], 'base64'));
    return cert.publicKey.export({ format: 'jwk' });
  }
  return null;
}
export async function evaluate(body = {}) {
  const { subject, resource, action } = body;
  const deny = (reason) => ({ decision: false, context: { reason_admin: { en: reason } } });
  if (subject?.type !== 'key' || !subject.id) return deny('subject must be {type:"key", id:<name>}');
  if (!resource?.id || resource.id !== subject.id) return deny('resource.id must equal subject.id');
  if (!action?.name) return deny('action.name is required');
  let key;
  try { key = keyFrom(resource); } catch (e) { return deny(`resource.key could not be read: ${e.message}`); }
  if (!key) return deny('resource.type must be jwk or x5c, with resource.key');
  const name = String(subject.id);
  let did = name.startsWith('did:') ? name : null;
  if (!did) {
    // a business identifier (IEC, EUID, LEI ...) resolves through the BTN Directory, which only lists proven identifiers
    const e = await db.one('select d.wallet_id, w.did from directory_entries d join wallets w on w.id=d.wallet_id where d.identifier=$1 and d.visibility=$2', [name, 'public']);
    if (!e) return deny(`No public binding is registered for ${name}`);
    did = e.did;
  }
  let doc;
  try { doc = await resolveDid(did); } catch (e) { return deny(`Could not resolve ${did}: ${e.message}`); }
  const tp = thumbprint(key);
  const vm = (doc?.verificationMethod || []).find((m) => m.publicKeyJwk && thumbprint(m.publicKeyJwk) === tp);
  if (!vm) return deny(`The key is not bound to ${name}`);
  const role = String(action.name);
  let ok = false; let why = '';
  if (role === ROLE_WALLET_PROVIDER) { ok = did === providerDid(); why = ok ? 'Registered wallet provider' : 'Not the wallet provider'; }
  else if (role.startsWith(ROLE_ISSUER()) || role === 'https://webuild-consortium.eu/ns/eaa-issuer-key') {
    const type = role.startsWith(`${ROLE_ISSUER()}/`) ? role.slice(ROLE_ISSUER().length + 1) : null;
    if (type) { const t = await isTrusted(did, type); ok = t.trusted; why = ok ? `Trusted to issue ${type}` : `Not trusted to issue ${type}`; }
    else { ok = !!(await db.one("select 1 as x from trust_registry where issuer_did=$1 and status='active' limit 1", [did])); why = ok ? 'Listed as a trusted issuer' : 'Not a listed issuer'; }
  } else return deny(`Unknown action ${role}`);
  const decision = { decision: ok, context: { reason_admin: { en: `${why}; key ${vm.id}` } } };
  const signer = await getSigner(await ensureKey(trustAnchorDid(), 'ES256', 'trust-anchor', 'trust-anchor'));
  decision.context.signed = signer.signJwt({ typ: 'authzen-decision+jwt' }, { iss: trustAnchorDid(), iat: nowSec(), exp: nowSec() + 300, request: { subject, resource: { id: resource.id, type: resource.type, jkt: tp }, action }, decision: ok });
  return decision;
}

// ---------------------------------------------------------------- WE BUILD interop test bed mapping
export const TEST_BED = [
  ['VCI-001', 'Authorization code flow, SD-JWT, jwk / jwk-kid / x509 signature', 'Issuer metadata advertises authorization_code with PAR + PKCE; dc+sd-jwt carries x5c; holder proofs with jwk', 'oid4vci_auth_code'],
  ['VCI-004', 'Authorization code flow, SD-JWT, did:web signature', 'Issuers are did:web; vc+sd-jwt and dc+sd-jwt kid resolve through did:web', 'oid4vci_auth_code'],
  ['VCI-005', 'Authorization code flow, mdoc, X.509', 'mso_mdoc configuration with x5chain in the COSE header', 'mdoc'],
  ['VCI-006', 'Pre-authorized code flow, SD-JWT, X.509', 'Pre-authorized code grant; dc+sd-jwt with x5c', 'oid4vci_pre_auth'],
  ['VCI-007', 'Pre-authorized code flow with tx_code, SD-JWT, X.509', 'tx_code (PIN) on offers', 'oid4vci_tx_code'],
  ['VCI-008', 'Pre-authorized code flow, mdoc, X.509', 'mso_mdoc over the pre-authorized grant', 'mdoc'],
  ['VP-001', 'DCQL request, x509 client_id, direct_post(.jwt)', 'x509_san_dns / x509_hash client ids; direct_post.jwt with ECDH-ES and X-Wing encryption', 'oid4vp_x509'],
  ['VP-002', 'DCQL request, family_name claim (PID)', 'DCQL claim paths; the wallet holds business credentials, not a natural-person PID', 'dcql'],
  ['VP-003', 'DCQL request, selective disclosure check', 'Only requested claims are disclosed; key binding JWT with nonce and aud', 'dcql'],
  ['VP-004', 'DCQL request with transaction_data', 'transaction_data_hashes in the key binding JWT', 'transaction_data'],
  ['VP-005', 'DCQL request, did:web client id, direct_post', 'decentralized_identifier client id prefix', 'oid4vp_did'],
  ['VP-006', 'DCQL request, did:web client id, request_uri GET', 'request_uri_method get and post', 'oid4vp_did'],
  ['VP-007', 'DCQL request, mdoc, x509 client id, direct_post, request_uri GET', 'mso_mdoc presentation with SessionTranscript', 'mdoc'],
];
