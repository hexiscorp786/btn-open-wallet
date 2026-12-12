import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, notFound, forbidden, nowSec, HttpError } from '../lib/util.js';
import { encrypt, decrypt, parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { resolveDid, resolveKey } from '../lib/did.js';
import { getSigner } from '../lib/keystore.js';
import { request as httpRequest } from '../lib/safefetch.js';
import { companion, verifyCompanion } from '../lib/pq.js';
import { getType } from './credentialTypes.js';
import { buildPresentation } from './present.js';
import { verifyCredential } from './verify.js';
import { einvoiceChecks, hashDocument, walletIdentifiers } from './webuild.js';
import { lookup, requesterProof } from './directory.js';
import { boundTo } from './identification.js';
import { addNotification } from './vault.js';
import { audit } from './audit.js';
import { emit } from './btnEvents.js';

// ----------------------------------------------------------------------------
// REGISTERED DELIVERY OF BUSINESS DOCUMENTS, wallet to wallet
// (from WE BUILD's QTSP group: ERDS / QERDS, ETSI EN 319 522; and the "documents vs attestations" decision)
//
// A document (an invoice PDF, an EN 16931 XML, a packing list) is NOT a credential. It travels as a document,
// and an ATTESTATION can vouch for it by hash (the eInvoice attestation's invoicePayloadHash).
// Every step leaves signed evidence, shaped like ETSI EN 319 522-3 evidence:
//   SubmissionAcceptance  (sender: "I sent exactly these bytes to you at this time")
//   ContentConsignment    (recipient wallet: "these bytes reached me intact")
//   AcceptanceByRecipient / RejectionByRecipient (recipient: "I accept / reject it")
// Each evidence is a compact JWS (JAdES-style) by the party's DID key, with an ML-DSA companion signature.
// Event names follow EN 319 522-2; the URIs are in the BTN namespace. Each wallet acts as its own delivery
// service here: this is evidence between the parties, NOT a qualified (QERDS) service.
// ----------------------------------------------------------------------------
const MAX_BYTES = 5 * 1024 * 1024;
export const EVENT = (name) => `${config.origin}/ns/erds/Event/${name}`;
const POLICY = () => `${config.origin}/ns/erds/policy/v1`;
const idOf = (did, name) => ({ Identity: { Name: name || did }, Identifier: { value: did, IdentifierSchemeName: 'DID' } });

async function signEvidence(wallet, event, d, extra = {}) {
  const ev = {
    version: '1.2.1', EvidenceIdentifier: uuid(), ERDSEventId: EVENT(event), EventTime: new Date().toISOString(),
    EvidenceIssuerPolicyID: { PolicyID: [POLICY()] }, EvidenceIssuerDetails: idOf(wallet.did, wallet.name),
    SenderDetails: idOf(d.sender_did, d.sender_name), RecipientDetails: [idOf(d.recipient_did, d.recipient_name)],
    MessageIdentifier: d.delivery_id, SubmissionTime: d.submitted_at,
    UserContentInfo: { AppLayerIdentifier: d.subject || '', PartsInfo: { PartInfo: [{ Identifier: d.filename, ContentType: d.media_type,
      DigestMethod: { Algorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' }, DigestValue: Buffer.from(d.doc_hash.replace(/^sha256:/, ''), 'hex').toString('base64') }] } },
    ...extra,
  };
  const signer = await getSigner(`${wallet.did}#key-1`);
  const jwt = signer.signJwt({ typ: 'erds-evidence+jwt' }, { iss: wallet.did, iat: nowSec(), evidence: ev });
  return { event, at: ev.EventTime, by: wallet.did, jwt, pq: await companion(jwt, wallet.did) };
}

/** Verify one evidence JWS. Returns the evidence object. expect: {by, event, deliveryId, docHash} */
export async function verifyEvidence(item, expect = {}) {
  const p = parseJwt(item.jwt);
  const kid = p.header.kid || '';
  if (p.header.typ !== 'erds-evidence+jwt') throw new Error('not an ERDS evidence JWS');
  if (expect.by && !kid.startsWith(`${expect.by}#`)) throw new Error(`evidence is not signed by ${expect.by}`);
  const { publicJwk } = await resolveKey(kid);
  if (!verifyJwtSignature(p, publicJwk)) throw new Error('evidence signature is invalid');
  if (item.pq) { const c = await verifyCompanion(item.jwt, item.pq, { expectDid: kid.split('#')[0] }); if (!c.ok) throw new Error('quantum-safe companion signature is invalid'); }
  const ev = p.payload.evidence || {};
  if (expect.event && ev.ERDSEventId !== EVENT(expect.event)) throw new Error(`expected ${expect.event} evidence`);
  if (expect.deliveryId && ev.MessageIdentifier !== expect.deliveryId) throw new Error('evidence is for another delivery');
  if (expect.docHash) {
    const want = Buffer.from(expect.docHash.replace(/^sha256:/, ''), 'hex').toString('base64');
    if (ev.UserContentInfo?.PartsInfo?.PartInfo?.[0]?.DigestValue !== want) throw new Error('evidence is for other content');
  }
  return ev;
}

async function deliveryEndpoint(did) {
  const doc = await resolveDid(did, { fresh: true });
  const s = (doc.service || []).find((x) => x.type === 'BTNRegisteredDelivery');
  if (!s?.serviceEndpoint || typeof s.serviceEndpoint !== 'string') throw bad('That wallet does not accept registered deliveries (no BTNRegisteredDelivery service in its DID document)', 'no_delivery_endpoint');
  return s.serviceEndpoint;
}

// ---------------------------------------------------------------- sending
export async function sendDocument(wallet, actor, member, { to, scheme, identifier, subject = '', filename, mediaType, contentBase64, attestationCredentialId } = {}) {
  let recipientDid = String(to || '').trim();
  let recipientName = null;
  if (!recipientDid && scheme && identifier) {
    const hit = await lookup({ scheme, identifier, requester_proof: await requesterProof(wallet) });
    recipientDid = hit.wallet.did; recipientName = hit.name;
  }
  if (!recipientDid.startsWith('did:')) throw bad('Say who receives it: a wallet DID, or an identifier listed in the BTN Directory', 'no_recipient');
  if (recipientDid === wallet.did) throw bad('You cannot send a document to your own wallet', 'self_delivery');
  if (!/^[\w .,()-]{1,120}$/.test(String(filename || ''))) throw bad('Give a simple file name (letters, digits, spaces, . , - _ ( ))', 'bad_filename');
  if (!/^[a-z]+\/[a-z0-9.+-]+$/i.test(String(mediaType || ''))) throw bad('Give the media type, for example application/pdf or application/xml', 'bad_media_type');
  const bytes = Buffer.from(String(contentBase64 || ''), 'base64');
  if (!bytes.length) throw bad('The document is empty', 'empty_document');
  if (bytes.length > MAX_BYTES) throw bad('Documents can be at most 5 MB', 'too_large');
  const docHash = hashDocument(bytes);
  const endpoint = await deliveryEndpoint(recipientDid);
  const id = uuid();
  const submittedAt = new Date().toISOString();
  const d = { delivery_id: id, sender_did: wallet.did, sender_name: wallet.name, recipient_did: recipientDid, recipient_name: recipientName, subject: String(subject).slice(0, 200), filename, media_type: mediaType, doc_hash: docHash, submitted_at: submittedAt };

  // optional: the attestation that vouches for this document (e.g. the eInvoice attestation), presented to the recipient
  let attestation = null; let attestationJti = null;
  if (attestationCredentialId) {
    const row = await db.one('select * from credentials where id=$1 and wallet_id=$2', [attestationCredentialId, wallet.id]);
    if (!row) throw bad('Attestation not found in this wallet', 'no_attestation');
    if (row.status !== 'valid') throw bad(`That attestation is ${row.status}`, 'attestation_unusable');
    const claims = JSON.parse(decrypt(row.claims_enc));
    if (claims.invoicePayloadHash && claims.invoicePayloadHash.toLowerCase() !== docHash) throw bad('This document does not match the attestation\'s invoicePayloadHash. Attach the exact invoice file the attestation was made for.', 'hash_mismatch');
    const t = await getType(row.type);
    attestation = (await buildPresentation(row, claims, t?.sd_claims || [], { reveal: t?.sd_claims || [], aud: recipientDid, nonce: id })).vp;
    attestationJti = row.jti;
  }
  const submission = await signEvidence(wallet, 'SubmissionAcceptance', d);
  const signer = await getSigner(`${wallet.did}#key-1`);
  const senderProof = signer.signJwt({ typ: 'btn-delivery+jwt' }, { iss: wallet.did, aud: recipientDid, iat: nowSec(), delivery_id: id, doc_hash: docHash });
  await db.query(`insert into deliveries(id, wallet_id, direction, peer_did, peer_name, subject, filename, media_type, size, doc_hash, doc_enc, attestation_jti, status, evidence)
    values($1,$2,'out',$3,$4,$5,$6,$7,$8,$9,$10,$11,'sent',$12::jsonb)`, [id, wallet.id, recipientDid, recipientName, d.subject, filename, mediaType, bytes.length, docHash, encrypt(bytes.toString('base64')), attestationJti, j([submission])]);

  const r = await httpRequest(endpoint, { method: 'POST', body: {
    delivery_id: id, sender_did: wallet.did, sender_name: wallet.name, subject: d.subject, filename, media_type: mediaType, submitted_at: submittedAt,
    content: bytes.toString('base64'), doc_hash: docHash, sender_proof: senderProof, evidence: [submission], ...(attestation ? { attestation } : {}),
    callback: `${config.origin}/wallets/${wallet.id}/deliveries/${id}/evidence` } });
  if (r.status >= 300 || !r.json?.evidence) {
    await db.query("update deliveries set status='failed', updated_at=now() where id=$1", [id]);
    throw bad(`The recipient's wallet did not accept the delivery: ${r.json?.error_description || r.json?.error || r.status}`, 'delivery_failed');
  }
  // the recipient's signed ContentConsignment evidence
  try { await verifyEvidence(r.json.evidence, { by: recipientDid, event: 'ContentConsignment', deliveryId: id, docHash }); } catch (e) {
    await db.query("update deliveries set status='failed', updated_at=now() where id=$1", [id]);
    throw bad(`The recipient's receipt evidence is not valid: ${e.message}`, 'bad_evidence');
  }
  await db.query("update deliveries set status='delivered', peer_delivery_id=$2, peer_name=coalesce(peer_name,$3), evidence=evidence || $4::jsonb, updated_at=now() where id=$1",
    [id, r.json.delivery_id || null, r.json.recipient_name || null, j([r.json.evidence])]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'delivery.sent', target: id, detail: { to: recipientDid, docHash, attestation: attestationJti } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'DOCUMENT_DELIVERY_SENT', subjectRef: wallet.did, docKey: docHash, data: { docHash, to: recipientDid, mediaType } });
  return getDelivery(wallet.id, id);
}

// ---------------------------------------------------------------- receiving (public endpoint)
const recent = new Map();
export async function receiveDelivery(walletId, body = {}) {
  const wallet = await db.one('select * from wallets where id=$1', [walletId]);
  if (!wallet) throw notFound('Wallet not found');
  const { delivery_id: did_, sender_did: sender, content, doc_hash: claimed, sender_proof: proof, filename, media_type: mediaType } = body;
  if (!did_ || !String(sender || '').startsWith('did:') || !content || !proof) throw bad('delivery_id, sender_did, content and sender_proof are required', 'invalid_request');
  const key = `${walletId}:${sender}`;
  const now = Date.now();
  const hits = (recent.get(key) || []).filter((t) => now - t < 60000); hits.push(now); recent.set(key, hits);
  if (hits.length > 20) throw new HttpError(429, 'Too many deliveries from this sender; try again in a minute', 'rate_limited');
  const pending = await db.one("select count(*)::int as n from deliveries where wallet_id=$1 and direction='in' and status='received'", [walletId]);
  if (pending.n >= 200) throw bad('This wallet has too many unopened deliveries', 'inbox_full');
  const bytes = Buffer.from(String(content), 'base64');
  if (!bytes.length || bytes.length > MAX_BYTES) throw bad('Document is empty or larger than 5 MB', 'too_large');
  const docHash = hashDocument(bytes);
  if (claimed && claimed !== docHash) throw bad('Content does not match doc_hash', 'hash_mismatch');
  // the sender proves who it is: proof signed by its DID, for us, for these bytes
  const p = parseJwt(proof);
  if (p.header.typ !== 'btn-delivery+jwt' || !String(p.header.kid || '').startsWith(`${sender}#`)) throw forbidden('sender_proof must be signed by the sender DID');
  const { publicJwk } = await resolveKey(p.header.kid);
  if (!verifyJwtSignature(p, publicJwk)) throw forbidden('sender_proof signature is invalid');
  if (p.payload.aud !== wallet.did || p.payload.delivery_id !== did_ || p.payload.doc_hash !== docHash || Math.abs(nowSec() - p.payload.iat) > 300) throw forbidden('sender_proof does not match this delivery');
  const sub = (body.evidence || [])[0];
  if (!sub) throw bad('SubmissionAcceptance evidence is required', 'invalid_request');
  try { await verifyEvidence(sub, { by: sender, event: 'SubmissionAcceptance', deliveryId: did_, docHash }); } catch (e) { throw bad(`Submission evidence: ${e.message}`, 'bad_evidence'); }
  if (await db.one("select id from deliveries where wallet_id=$1 and direction='in' and peer_did=$2 and peer_delivery_id=$3", [walletId, sender, did_])) throw bad('This delivery was already received', 'duplicate');

  // the attestation that vouches for the document (documents vs attestations): verify it and apply its rules
  let check = null; let vpEnc = null;
  if (typeof body.attestation === 'string' && body.attestation.length < 100000) {
    const res = await verifyCredential(body.attestation, { expectKb: { aud: wallet.did, nonce: did_ }, partial: true, strictStatus: false });
    const holderOk = await boundTo(res, sender);
    check = { type: res.type, issuer: res.issuer, issuerName: res.trust?.name || null, ok: res.ok && holderOk, status: res.status,
      checks: [...res.checks, { id: 'from_sender', label: 'The attestation belongs to the sender', ok: holderOk, detail: holderOk ? 'Bound to the sending wallet' : 'Bound to another holder' }] };
    if (res.type === 'EInvoiceAttestation' && res.subject) {
      const ir = await einvoiceChecks({ subject: res.subject, document: bytes, receiver: await walletIdentifiers(walletId), baseOk: res.ok && holderOk });
      check.rules = ir; check.ok = check.ok && ir.ok; check.quarantine = ir.quarantine;
    }
    vpEnc = encrypt(body.attestation);
  }
  const id = uuid();
  const d = { delivery_id: did_, sender_did: sender, sender_name: String(body.sender_name || '').slice(0, 120) || null, recipient_did: wallet.did, recipient_name: wallet.name,
    subject: String(body.subject || '').slice(0, 200), filename: String(filename || 'document').slice(0, 120), media_type: String(mediaType || 'application/octet-stream').slice(0, 100), doc_hash: docHash, submitted_at: body.submitted_at || null };
  const consignment = await signEvidence(wallet, 'ContentConsignment', d);
  const callback = /^https?:\/\//.test(String(body.callback || '')) ? String(body.callback) : null;
  await db.query(`insert into deliveries(id, wallet_id, direction, peer_did, peer_name, peer_delivery_id, callback, subject, filename, media_type, size, doc_hash, doc_enc, status, evidence, attestation_vp_enc, attestation_check)
    values($1,$2,'in',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'received',$13::jsonb,$14,$15::jsonb)`,
  [id, walletId, sender, d.sender_name, did_, callback, d.subject, d.filename, d.media_type, bytes.length, docHash, encrypt(bytes.toString('base64')), j([sub, consignment]), vpEnc, check ? j(check) : null]);
  await addNotification(walletId, null, 'delivery', `${d.sender_name || sender} sent you "${d.filename}"${check ? (check.ok ? ' with a valid attestation' : ' with an attestation that did not pass its checks') : ''}. Open "Documents" to accept or reject.`);
  await audit({ walletId, actor: sender, action: 'delivery.received', target: id, detail: { docHash, attestation: check?.type || null, ok: check?.ok ?? null } });
  await emit({ actorDid: wallet.did, walletId, type: 'DOCUMENT_DELIVERY_RECEIVED', subjectRef: wallet.did, docKey: docHash, data: { docHash, from: sender } });
  return { delivery_id: id, recipient_name: wallet.name, evidence: consignment };
}

// ---------------------------------------------------------------- accept / reject (recipient) and evidence back to the sender
export async function decide(wallet, actor, id, { accept, reason = '' } = {}) {
  const r = await db.one("select * from deliveries where id=$1 and wallet_id=$2 and direction='in'", [id, wallet.id]);
  if (!r) throw notFound('Delivery not found');
  if (r.status !== 'received') throw bad('This delivery was already accepted or rejected', 'already_decided');
  const d = { delivery_id: r.peer_delivery_id, sender_did: r.peer_did, sender_name: r.peer_name, recipient_did: wallet.did, recipient_name: wallet.name, subject: r.subject, filename: r.filename, media_type: r.media_type, doc_hash: r.doc_hash, submitted_at: null };
  const ev = await signEvidence(wallet, accept ? 'AcceptanceByRecipient' : 'RejectionByRecipient', d,
    accept ? {} : { EventReasons: { EventReason: [{ Code: `${config.origin}/ns/erds/reason/rejected`, Details: [String(reason).slice(0, 300)].filter(Boolean) }] } });
  await db.query('update deliveries set status=$2, evidence=evidence || $3::jsonb, updated_at=now() where id=$1', [id, accept ? 'accepted' : 'rejected', j([ev])]);
  let told = false;
  if (r.callback) {
    const res = await httpRequest(r.callback, { method: 'POST', body: { delivery_id: r.peer_delivery_id, evidence: ev } }).catch(() => null);
    told = !!res && res.status < 300;
  }
  await audit({ walletId: wallet.id, actor: actor.email, action: accept ? 'delivery.accepted' : 'delivery.rejected', target: id, detail: { told } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: accept ? 'DOCUMENT_DELIVERY_ACCEPTED' : 'DOCUMENT_DELIVERY_REJECTED', subjectRef: wallet.did, docKey: r.doc_hash, data: { docHash: r.doc_hash, ...(accept ? {} : { reason: 'rejected' }) } });
  return { ...(await getDelivery(wallet.id, id)), senderTold: told };
}

// Public: the recipient's acceptance/rejection evidence arrives back at the sender
export async function receiveEvidence(walletId, id, body = {}) {
  const r = await db.one("select * from deliveries where id=$1 and wallet_id=$2 and direction='out'", [id, walletId]);
  if (!r) throw notFound('Delivery not found');
  if (!body.evidence?.jwt) throw bad('evidence is required', 'invalid_request');
  const ev = await verifyEvidence(body.evidence, { by: r.peer_did, deliveryId: id, docHash: r.doc_hash }).catch((e) => { throw bad(`Evidence is not valid: ${e.message}`, 'bad_evidence'); });
  const status = ev.ERDSEventId === EVENT('AcceptanceByRecipient') ? 'accepted' : ev.ERDSEventId === EVENT('RejectionByRecipient') ? 'rejected' : null;
  if (!status) throw bad('Only acceptance or rejection evidence is expected here', 'bad_evidence');
  if (['accepted', 'rejected'].includes(r.status)) return { ok: true, status: r.status };
  await db.query('update deliveries set status=$2, evidence=evidence || $3::jsonb, updated_at=now() where id=$1', [id, status, j([body.evidence])]);
  await addNotification(walletId, null, 'delivery', `"${r.filename}" was ${status} by ${r.peer_name || r.peer_did}. Signed evidence is kept with the delivery.`);
  return { ok: true, status };
}

// ---------------------------------------------------------------- viewing
const shape = (r, full = false) => ({
  id: r.id, direction: r.direction, peer: r.peer_did, peerName: r.peer_name, subject: r.subject, filename: r.filename, mediaType: r.media_type, size: r.size,
  docHash: r.doc_hash, status: r.status, attestationJti: r.attestation_jti, attestation: r.attestation_check || null, createdAt: r.created_at, updatedAt: r.updated_at,
  evidence: (r.evidence || []).map((e) => ({ event: e.event, at: e.at, by: e.by, ...(full ? { jwt: e.jwt, pq: e.pq } : {}) })),
});
export async function listDeliveries(walletId) {
  return (await db.query('select * from deliveries where wallet_id=$1 order by created_at desc limit 200', [walletId])).map((r) => shape(r));
}
export async function getDelivery(walletId, id) {
  const r = await db.one('select * from deliveries where id=$1 and wallet_id=$2', [id, walletId]);
  if (!r) throw notFound('Delivery not found');
  return shape(r, true);
}
export async function documentContent(walletId, id) {
  const r = await db.one('select filename, media_type, doc_enc, doc_hash from deliveries where id=$1 and wallet_id=$2', [id, walletId]);
  if (!r?.doc_enc) throw notFound('Document not found');
  const bytes = Buffer.from(decrypt(r.doc_enc), 'base64');
  if (hashDocument(bytes) !== r.doc_hash) throw new Error('Stored document does not match its hash');
  return { filename: r.filename, mediaType: r.media_type, bytes };
}
// Anyone can check an evidence file offline-style: signature, quantum-safe companion, and what it says.
export async function checkEvidence(item) {
  const ev = await verifyEvidence(item);
  return { ok: true, event: ev.ERDSEventId?.split('/').pop(), at: ev.EventTime, issuer: ev.EvidenceIssuerDetails?.Identifier?.value, sender: ev.SenderDetails?.Identifier?.value,
    recipient: ev.RecipientDetails?.[0]?.Identifier?.value, message: ev.MessageIdentifier, digest: ev.UserContentInfo?.PartsInfo?.PartInfo?.[0]?.DigestValue };
}
