import { db, j } from '../db.js';
import { config } from '../config.js';
import { getSigner } from '../lib/keystore.js';
import { addProof } from '../lib/formats.js';
import { uuid, bad, notFound } from '../lib/util.js';
import { audit } from './audit.js';

// ----------------------------------------------------------------------------
// UN Transparency Protocol (UN/CEFACT, UNTP) support.
//   Digital Identity Anchor (DIA): DGFT (the IEC registrar) links an IEC to the exporter's DID.
//     Issued into the wallet like any credential (type DigitalIdentityAnchor) and also PUBLISHED,
//     because UNTP anchors are meant to be found by anyone.
//   Digital Traceability Event (DTE): a "move" event for an export shipment, published by Customs.
//   Identity Resolver (IDR, ISO/IEC 18975 style): /idr/iec/{IEC} returns a linkset (RFC 9264)
//     pointing to the anchor, the DID, traceability events and BTN registry history.
// Credentials are W3C VC 2.0 JSON-LD with Data Integrity proofs (eddsa-jcs-2022).
// ----------------------------------------------------------------------------

const UNTP_CTX = 'https://test.uncefact.org/vocabulary/untp/dia/0.6.0/';
const DTE_CTX = 'https://test.uncefact.org/vocabulary/untp/dte/0.6.0/';
export const IEC_SCHEME = { type: 'IdentifierScheme', id: 'https://www.dgft.gov.in/iec', name: 'Importer Exporter Code (DGFT, India)' };
const docUrl = (id) => `${config.origin}/untp/documents/${id}`;

// Claims for a DIA, from IEC details (used by the issuer kit form and by publishAnchor)
export const diaClaims = ({ iec, legalName }) => ({ registeredId: iec, name: legalName, idScheme: IEC_SCHEME, registerType: 'Business', registrationScopeList: ['https://www.dgft.gov.in/iec'] });

// Publish a public copy of a Digital Identity Anchor (called when DGFT issues one)
export async function publishAnchor(issuer, subject, jti) {
  const id = uuid();
  let vc = {
    '@context': ['https://www.w3.org/ns/credentials/v2', UNTP_CTX], id: docUrl(id),
    type: ['VerifiableCredential', 'DigitalIdentityAnchor'], issuer: { type: ['CredentialIssuer'], id: issuer.did, name: issuer.name },
    validFrom: new Date().toISOString(), relatedCredential: jti,
    credentialSubject: { type: ['RegisteredIdentity'], id: subject.id, name: subject.name, registeredId: subject.registeredId, idScheme: subject.idScheme, registerType: subject.registerType, registrationScopeList: subject.registrationScopeList || [] },
  };
  vc = addProof(vc, await getSigner(`${issuer.did}#key-1`));
  await db.query('insert into untp_documents(id,kind,subject_key,issuer_did,doc) values($1,$2,$3,$4,$5::jsonb)', [id, 'dia', `iec:${subject.registeredId}`, issuer.did, j(vc)]);
  return docUrl(id);
}

// Customs publishes a "move" traceability event for a shipment it has cleared.
export async function publishShipmentEvent(issuerId, { shippingBillJti }) {
  const issuer = await db.one('select * from issuers where id=$1', [issuerId]);
  const sb = await db.one("select * from issued_credentials where jti=$1 and issuer_id=$2 and type='ShippingBillCredential'", [shippingBillJti, issuerId]);
  if (!issuer || !sb) throw notFound('Shipping bill not found for this issuer');
  const c = sb.claims;
  if (!['let_export_order', 'egm_filed'].includes(c.stage)) throw bad('A shipment event can be published once Let Export Order is granted (stage LEO or EGM)', 'not_cleared');
  const id = uuid();
  const sbUri = `${config.origin}/idr/sb/${encodeURIComponent(c.portCode || 'IN')}/${encodeURIComponent(c.shippingBillNumber)}`;
  let vc = {
    '@context': ['https://www.w3.org/ns/credentials/v2', DTE_CTX], id: docUrl(id),
    type: ['VerifiableCredential', 'DigitalTraceabilityEvent'], issuer: { type: ['CredentialIssuer'], id: issuer.did, name: issuer.name }, validFrom: new Date().toISOString(),
    credentialSubject: [{
      type: ['TransactionEvent', 'Event'], id: `${config.origin}/untp/events/${id}`, processType: 'move', eventTime: new Date(c.egmDate || c.leoDate || sb.created_at).toISOString(),
      action: 'observe', disposition: c.stage === 'egm_filed' ? 'https://ref.gs1.org/cbv/Disp-in_transit' : 'https://ref.gs1.org/cbv/Disp-active',
      bizStep: 'https://ref.gs1.org/cbv/BizStep-shipping', bizLocation: c.portCode ? `${config.origin}/idr/port/${encodeURIComponent(c.portCode)}` : undefined,
      sourcePartyID: `${config.origin}/idr/iec/${encodeURIComponent(c.iec)}`, destinationPartyID: c.buyerCountry ? `urn:iso:std:iso:3166:${c.buyerCountry}` : undefined,
      epcList: [{ type: ['Item'], id: sbUri, name: `Shipping Bill ${c.shippingBillNumber}` }],
      bizTransactionList: (c.invoiceRefs || []).map((r) => ({ type: 'inv', value: r.invoiceNumber })),
    }],
  };
  vc = addProof(JSON.parse(JSON.stringify(vc)), await getSigner(`${issuer.did}#key-1`));
  await db.query('insert into untp_documents(id,kind,subject_key,issuer_did,doc) values($1,$2,$3,$4,$5::jsonb)', [id, 'dte', `iec:${c.iec}`, issuer.did, j(vc)]);
  await audit({ actor: issuer.did, action: 'untp.dte_published', target: id, detail: { shippingBill: c.shippingBillNumber } });
  return { id, url: docUrl(id), credential: vc };
}

export async function getDocument(id) {
  const r = await db.one('select doc from untp_documents where id=$1', [id]);
  if (!r) throw notFound('Document not found');
  return r.doc;
}

// Identity Resolver: a linkset for an IEC
export async function resolveIec(iec, linkType = null) {
  const key = `iec:${String(iec).toUpperCase()}`;
  const docs = await db.query('select id, kind, created_at from untp_documents where subject_key=$1 order by created_at desc', [key]);
  const wallet = await db.one('select did, name from wallets where iec=$1 limit 1', [String(iec).toUpperCase()]).catch(() => null);
  const anchor = `${config.origin}/idr/iec/${encodeURIComponent(iec)}`;
  const LT = 'https://test.uncefact.org/vocabulary/untp/linkType#';
  const links = {
    [`${LT}dia`]: docs.filter((d) => d.kind === 'dia').map((d) => ({ href: docUrl(d.id), type: 'application/vc+ld+json', title: 'Digital Identity Anchor' })),
    [`${LT}traceabilityInformation`]: docs.filter((d) => d.kind === 'dte').map((d) => ({ href: docUrl(d.id), type: 'application/vc+ld+json', title: 'Traceability event' })),
    ...(wallet ? { 'https://www.w3.org/ns/did#did': [{ href: wallet.did, title: `DID of ${wallet.name}` }] } : {}),
    [`${LT}registryHistory`]: [{ href: `${config.btnRegistryUrl}/events?subject=${encodeURIComponent(wallet?.did || '')}`, type: 'application/json', title: 'BTN registry events (references only)' }],
  };
  const filtered = linkType ? Object.fromEntries(Object.entries(links).filter(([k]) => k === linkType || k.endsWith(`#${linkType}`))) : links;
  return { linkset: [{ anchor, ...Object.fromEntries(Object.entries(filtered).filter(([, v]) => v.length)) }] };
}
