import { typeForVct } from '../lib/vct.js';
import { db, j } from '../db.js';
import { uuid, bad, notFound, forbidden, nowSec, randomToken } from '../lib/util.js';
import { encrypt, decrypt, parseJwt } from '../lib/crypto.js';
import { getSigner, ensureKey } from '../lib/keystore.js';
import { generateKey, signJws, publicOnly } from '../lib/jose.js';
import { makeDpop } from './oauth.js';
import { attestationHeaders } from './walletProvider.js';
import { config } from '../config.js';
import { sha256b64u } from '../lib/util.js';
import { request as httpRequest, getJson } from '../lib/safefetch.js';
import { verifyCredential } from './verify.js';
import { getType, extractRefs } from './credentialTypes.js';
import { audit } from './audit.js';
import { emit, docKeyFor } from './btnEvents.js';
import { splitSdJwt } from '../lib/sdjwt.js';
import { typeFromDoctype } from '../lib/mdoc.js';
import { sendNotice } from './notify.js';

const GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

// ------------------------------------------------------------------ helpers
export async function addNotification(walletId, credentialId, kind, message) {
  await db.query('insert into notifications(id,wallet_id,credential_id,kind,message) values($1,$2,$3,$4,$5)', [uuid(), walletId, credentialId, kind, message]);
}


function summarise(typeRow, claims) {
  const c = claims;
  switch (typeRow?.type) {
    case 'IECDIACredential': return { title: c.legalName || c.iec, subtitle: `IEC ${c.iec}` };
    case 'DSACredential': return { title: c.delegateName, subtitle: `Signs for IEC ${c.iec}: ${[].concat(c.scope || []).join(', ')}` };
    case 'InvoiceCredential': return { title: `Invoice ${c.invoiceNumber}`, subtitle: `${c.currency || ''} ${c.invoiceValue ?? ''} · ${c.buyerName || ''}` };
    case 'ShippingBillCredential': return { title: `Shipping bill ${c.shippingBillNumber}`, subtitle: `Stage: ${String(c.stage || '').replace(/_/g, ' ')}` };
    case 'CreditNoteCredential': return { title: `Credit note ${c.noteNumber}`, subtitle: `${c.currency} ${c.amount} against ${c.refersToInvoice?.invoiceNumber}` };
    case 'DebitNoteCredential': return { title: `Debit note ${c.noteNumber}`, subtitle: `${c.currency} ${c.amount} against ${c.refersToInvoice?.invoiceNumber}` };
    case 'IRMCredential': return { title: `IRM ${c.irmNumber}`, subtitle: `${c.currency} ${c.amount}` };
    case 'EInvoiceAttestation': return { title: `eInvoice ${c.invoiceNumber}`, subtitle: `${c.InvoiceCurrencyCode || ''} ${c.amountDueForPayment ?? ''} · ${c.seller?.name || ''}${c.invoiceLifecycleStatus && c.invoiceLifecycleStatus !== 'active' ? ` · ${c.invoiceLifecycleStatus}` : ''}` };
    case 'EBWOIDCredential': return { title: c.name || c.euid, subtitle: `EUID ${c.euid || ''} · ${c.issuing_authority || ''}` };
    case 'PaymentTermsAttestation': return { title: `Payment terms ${c.payment_due || ''}`, subtitle: `${c.currency || ''} · ${c.incoterm || ''}` };
    default: return { title: typeRow?.display_name || 'Credential', subtitle: '' };
  }
}

function present(row, withSecrets = false) {
  const claims = JSON.parse(decrypt(row.claims_enc));
  const out = {
    id: row.id, type: row.type, issuer: row.issuer_did, jti: row.jti, status: row.status, current: row.is_current, version: row.version,
    supersedes: row.supersedes_jti, supersededBy: row.superseded_by, validFrom: row.valid_from, validUntil: row.valid_until,
    lastCheckedAt: row.last_checked_at, statusDetail: row.status_detail, holder: row.holder_did_url, holderMemberId: row.holder_member_id,
    receivedAt: row.created_at, source: row.source, claims, format: row.format || 'vc+sd-jwt',
    copies: 1 + (row.batch_enc?.length || 0), copiesUsed: row.batch_used || 0,
  };
  if (withSecrets) out.raw = decrypt(row.raw_enc);
  return out;
}

// ------------------------------------------------------------------ storing, versioning, linking
// Stores the credential exactly as issued. Never edits or re-signs it.
export async function storeCredential(wallet, actor, token, { holderMemberId = null, source = 'issuance', batch = [], notificationId = null, issuerBase = null } = {}) {
  if (token && typeof token === 'object') token = JSON.stringify(token); // JSON-LD credentials are stored as text
  const v = await verifyCredential(token, { allowUntrusted: true, strictStatus: false });
  const sig = v.checks.find((c) => c.id === 'issuer_signature');
  if (!v.subject || !sig?.ok) {
    throw bad('This credential could not be verified: ' + (v.checks.filter((c) => !c.ok).map((c) => c.detail).join('; ') || 'unknown error'), 'verify_failed', { checks: v.checks });
  }
  const typeRow = v.typeRow;
  if (!typeRow) throw bad(`Credential type ${v.type} is not registered with this wallet. Ask the administrator to register its schema.`, 'unknown_type', { checks: v.checks });
  const schema = v.checks.find((c) => c.id === 'schema');
  if (!schema.ok) throw bad(`Credential does not match the ${typeRow.display_name} schema: ${schema.detail}`, 'schema_failed', { checks: v.checks });

  // The credential must be bound to a key this wallet holds, otherwise it can never be presented.
  // SD-JWT: cnf.kid or cnf.jwk; JWT VC and JSON-LD VC: the subject DID's key.
  let holderKid = v.payload.cnf?.kid || null;
  if (!holderKid && v.payload.cnf?.jwk) {
    const k = await db.one("select did_url from keys where public_jwk->>'x' = $1", [v.payload.cnf.jwk.x]);
    holderKid = k?.did_url || null;
  }
  if (!holderKid && v.subject?.id?.startsWith('did:')) holderKid = `${v.subject.id}#key-1`;
  if (!holderKid) throw bad('Credential is not bound to a holder key', 'no_holder');
  const key = await db.one('select owner_type, owner_id from keys where did_url=$1', [holderKid]);
  if (!key) throw bad('This credential is bound to a key that is not held in this wallet, so it cannot be stored here', 'foreign_holder');
  let memberId = holderMemberId;
  if (key.owner_type === 'wallet' && key.owner_id !== wallet.id) throw bad('Credential belongs to a different wallet', 'foreign_holder');
  if (key.owner_type === 'member') {
    const [wid, uid] = key.owner_id.split(':');
    if (wid !== wallet.id) throw bad('Credential belongs to a different wallet', 'foreign_holder');
    memberId = uid;
  }

  const claims = { ...v.subject, id: v.subject.id || holderKid.split('#')[0] };
  const refs = extractRefs(typeRow, claims);
  const version = typeRow.versioned ? Number(claims.version || 1) : 1;
  const supersedes = claims.supersedes || null;
  const vkeyName = Object.keys(typeRow.refs || {}).find((k) => k !== 'iec');
  const vkeyVal = typeRow.versioned && vkeyName ? refs.find(([k]) => k === vkeyName)?.[1] : null;

  const dup = await db.one('select id from credentials where wallet_id=$1 and jti=$2', [wallet.id, v.jti]);
  if (dup) throw bad('This credential is already in the wallet', 'duplicate', { id: dup.id });

  const id = uuid();
  let status = v.status;
  let isCurrent = true;
  const events = [];

  await db.tx(async (t) => {
    if (typeRow.versioned && vkeyVal) {
      const siblings = await t.query(
        `select c.id, c.version, c.jti, c.status from credentials c join credential_refs r on r.credential_id=c.id
         where c.wallet_id=$1 and c.type=$2 and c.issuer_did=$3 and r.ref_key=$4 and r.ref_value=$5`,
        [wallet.id, v.type, v.issuer, vkeyName, vkeyVal]);
      if (siblings.some((s) => s.version === version)) throw bad(`Version ${version} of this ${typeRow.display_name} is already stored`, 'duplicate_version');
      const newer = siblings.find((s) => s.version > version);
      if (newer) { isCurrent = false; status = 'superseded'; }
      for (const s of siblings.filter((x) => x.version < version)) {
        await t.query("update credentials set status='superseded', is_current=false, superseded_by=$2 where id=$1", [s.id, id]);
        events.push({ cid: s.id, msg: `${typeRow.display_name} ${vkeyVal}: version ${s.version} replaced by version ${version}` });
      }
    }
    await t.query(
      `insert into credentials(id,wallet_id,holder_did_url,holder_member_id,type,issuer_did,jti,raw_enc,claims_enc,status,is_current,version,supersedes_jti,valid_from,valid_until,last_checked_at,status_detail,source,format,batch_enc,notification_id,issuer_base)
       values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,now(),$16::jsonb,$17,$18,$19::jsonb,$20,$21)`,
      [id, wallet.id, holderKid, memberId, v.type, v.issuer, v.jti || v.payload.id, encrypt(token), encrypt(JSON.stringify(claims)),
        status, isCurrent, version, supersedes, v.validFrom, v.validUntil,
        JSON.stringify({ checks: v.checks, trust: v.trust }), source, v.format || 'vc+sd-jwt', JSON.stringify(batch.map((b) => encrypt(typeof b === 'string' ? b : JSON.stringify(b)))), notificationId, issuerBase]);
    for (const [k, val] of refs) await t.query('insert into credential_refs(credential_id,ref_key,ref_value) values($1,$2,$3)', [id, k, val]);
    await t.query('insert into status_checks(id,credential_id,result,detail) values($1,$2,$3,$4::jsonb)', [uuid(), id, status, JSON.stringify({ checks: v.checks })]);
  });

  const s = summarise(typeRow, claims);
  await addNotification(wallet.id, id, 'received', `${typeRow.display_name} received: ${s.title}`);
  for (const e of events) await addNotification(wallet.id, e.cid, 'superseded', e.msg);
  if (/^(Credit|Debit)NoteCredential$/.test(v.type)) {
    await addNotification(wallet.id, id, 'note', `${typeRow.display_name} ${claims.noteNumber} raised against invoice ${claims.refersToInvoice?.invoiceNumber}. The invoice value is unchanged; see the net value on the invoice.`);
  }
  if (status === 'untrusted') await addNotification(wallet.id, id, 'warning', `${typeRow.display_name} is from an issuer not in the trust registry. It is stored but banks may not accept it.`);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'credential.stored', target: id, detail: { type: v.type, jti: v.jti, issuer: v.issuer, version, status, source } });
  for (const e of events) await propagateStatus(e.cid, 'superseded', 'A newer version was received');
  const { docKey, docType } = docKeyFor(v.type, claims);
  const evType = source === 'import' ? 'CREDENTIAL_IMPORTED' : (version > 1 || supersedes) ? 'CREDENTIAL_VERSION_RECEIVED' : 'CREDENTIAL_RECEIVED';
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: evType, subjectRef: wallet.did, credentialRef: v.jti, docKey, docType,
    data: { credentialType: v.type, issuer: v.issuer, version, status, supersedesRef: supersedes || undefined } });
  return getCredential(wallet.id, id);
}

// ------------------------------------------------------------------ reading
export async function listCredentials(walletId, { type, includeHistory = false } = {}) {
  const rows = await db.query('select * from credentials where wallet_id=$1 order by created_at desc', [walletId]);
  return rows
    .filter((r) => (!type || r.type === type) && (includeHistory || r.is_current))
    .map((r) => {
      const c = present(r);
      const { claims, ...rest } = c;
      return { ...rest, summary: summarise({ type: r.type }, claims), refs: undefined };
    });
}

export async function getCredential(walletId, id, { withRaw = false } = {}) {
  const row = await db.one('select * from credentials where id=$1 and wallet_id=$2', [id, walletId]);
  if (!row) throw notFound('Credential not found');
  const cred = present(row, withRaw);
  const typeRow = await getType(row.type);
  cred.typeInfo = { displayName: typeRow?.display_name, sdClaims: typeRow?.sd_claims || [], holderKind: typeRow?.holder_kind, versioned: typeRow?.versioned };
  const order = Object.keys(typeRow?.subject_schema?.properties || {});
  cred.claims = Object.fromEntries([...order.filter((k) => k in cred.claims), ...Object.keys(cred.claims).filter((k) => !order.includes(k))].map((k) => [k, cred.claims[k]]));
  cred.summary = summarise(typeRow, cred.claims);
  const refs = await db.query('select ref_key, ref_value from credential_refs where credential_id=$1', [id]);
  cred.refs = refs;

  // version history (same issuer, type and business key)
  if (typeRow?.versioned) {
    const vkeyName = Object.keys(typeRow.refs || {}).find((k) => k !== 'iec');
    const vkey = refs.find((r) => r.ref_key === vkeyName)?.ref_value;
    if (vkey) {
      const rows = await db.query(
        `select c.id, c.version, c.status, c.jti, c.created_at, c.is_current from credentials c join credential_refs r on r.credential_id=c.id
         where c.wallet_id=$1 and c.type=$2 and c.issuer_did=$3 and r.ref_key=$4 and r.ref_value=$5 order by c.version desc`,
        [walletId, row.type, row.issuer_did, vkeyName, vkey]);
      cred.history = rows.map((r) => ({ id: r.id, version: r.version, status: r.status, current: r.is_current, receivedAt: r.created_at }));
    }
  }

  // related credentials: same invoice, same shipping bill, plus identity and authority for the same IEC
  const related = [];
  const seen = new Set([id]);
  for (const r of refs.filter((x) => x.ref_key !== 'iec')) {
    const rows = await db.query(
      `select c.* from credentials c join credential_refs x on x.credential_id=c.id
       where c.wallet_id=$1 and x.ref_key=$2 and x.ref_value=$3 and c.is_current`, [walletId, r.ref_key, r.ref_value]);
    for (const o of rows) {
      if (seen.has(o.id)) continue;
      seen.add(o.id);
      const oc = present(o);
      related.push({ id: o.id, type: o.type, status: o.status, summary: summarise({ type: o.type }, oc.claims), link: ({ invoiceNumber: 'invoice', shippingBillNumber: 'shipping bill' }[r.ref_key] || r.ref_key) + ` ${r.ref_value}` });
    }
  }
  const iec = refs.find((x) => x.ref_key === 'iec')?.ref_value;
  if (iec && !['IECDIACredential', 'DSACredential'].includes(row.type)) {
    const rows = await db.query(
      `select c.* from credentials c join credential_refs x on x.credential_id=c.id
       where c.wallet_id=$1 and x.ref_key='iec' and x.ref_value=$2 and c.is_current and c.type in ('IECDIACredential','DSACredential')`, [walletId, iec]);
    for (const o of rows) {
      if (seen.has(o.id)) continue;
      seen.add(o.id);
      related.push({ id: o.id, type: o.type, status: o.status, summary: summarise({ type: o.type }, present(o).claims), link: `IEC ${iec}` });
    }
  }
  cred.related = related;

  // net value: derived, never written into the invoice
  if (row.type === 'InvoiceCredential') {
    const notes = [];
    for (const rel of related.filter((x) => /^(Credit|Debit)NoteCredential$/.test(x.type))) {
      const n = present(await db.one('select * from credentials where id=$1', [rel.id]));
      notes.push({ id: rel.id, type: rel.type, status: rel.status, noteNumber: n.claims.noteNumber, amount: n.claims.amount, currency: n.claims.currency, date: n.claims.noteDate });
    }
    const valid = notes.filter((n) => n.status === 'valid' && n.currency === cred.claims.currency);
    const delta = valid.reduce((s, n) => s + (n.type === 'CreditNoteCredential' ? -n.amount : n.amount), 0);
    cred.derived = { notes, netValue: Math.round((Number(cred.claims.invoiceValue) + delta) * 100) / 100, currency: cred.claims.currency,
      label: 'Derived by the wallet from the notes it holds. The issuer remains the source of truth for the invoice.' };
  }
  cred.checksHistory = (await db.query('select checked_at, result, detail from status_checks where credential_id=$1 order by checked_at desc limit 20', [id]));
  return cred;
}

// ------------------------------------------------------------------ status tracking and alerts
export async function refreshStatus(credentialId, { actor = 'system' } = {}) {
  const row = await db.one('select * from credentials where id=$1', [credentialId]);
  if (!row) throw notFound('Credential not found');
  const token = decrypt(row.raw_enc);
  const v = await verifyCredential(token, { allowUntrusted: true, strictStatus: false });
  let status = v.status;
  if (row.superseded_by) status = 'superseded';
  if (status === 'invalid' && v.checks.some((c) => c.id === 'status_unreachable' && !c.ok)) status = row.status; // keep last known if the issuer is unreachable
  await db.query('insert into status_checks(id,credential_id,result,detail) values($1,$2,$3,$4::jsonb)', [uuid(), row.id, status, JSON.stringify({ checks: v.checks })]);
  await db.query('update credentials set last_checked_at=now(), status=$2, status_detail=$3::jsonb, is_current=$4 where id=$1',
    [row.id, status, JSON.stringify({ checks: v.checks, trust: v.trust }), row.superseded_by ? false : row.is_current]);
  if (status !== row.status) {
    const label = { revoked: 'was revoked by the issuer', suspended: 'was suspended by the issuer', expired: 'has expired', valid: 'is valid again', superseded: 'was replaced by a newer version', untrusted: 'issuer is no longer trusted', invalid: 'failed verification' }[status] || `is now ${status}`;
    const typeRow = await getType(row.type);
    const s = summarise(typeRow, JSON.parse(decrypt(row.claims_enc)));
    await addNotification(row.wallet_id, row.id, 'status', `${typeRow?.display_name || row.type} "${s.title}" ${label}.${status === 'expired' ? ' Ask the issuer for a fresh one.' : ''}`);
    await audit({ walletId: row.wallet_id, actor, action: 'credential.status_changed', target: row.id, detail: { from: row.status, to: status } });
    await propagateStatus(row.id, status, label);
    const w = await db.one('select id, did from wallets where id=$1', [row.wallet_id]);
    const { docKey, docType } = docKeyFor(row.type, JSON.parse(decrypt(row.claims_enc)));
    await emit({ actorDid: w.did, walletId: w.id, type: 'CREDENTIAL_STATUS_CHANGED', subjectRef: w.did, credentialRef: row.jti, docKey, docType, data: { credentialType: row.type, from: row.status, to: status } });
  }
  return { id: row.id, status, changed: status !== row.status };
}

// Tell banks that already received this credential, but only where the exporter allowed updates when consenting.
async function propagateStatus(credentialId, status, label) {
  const consents = await db.query("select * from consents where status='granted' and allow_updates and notify_url is not null and credential_ids @> $1::jsonb", [JSON.stringify([credentialId])]);
  for (const c of consents) {
    if (c.expires_at && new Date(c.expires_at) < new Date()) continue;
    const row = await db.one('select jti, type from credentials where id=$1', [credentialId]);
    await sendNotice(c, { event: 'credential.status_changed', jti: row.jti, type: row.type, status, message: label });
  }
}

export async function refreshAll() {
  const rows = await db.query("select id from credentials where status not in ('revoked','superseded') order by last_checked_at nulls first limit 500");
  for (const r of rows) {
    try { await refreshStatus(r.id); } catch (e) { console.error('status refresh failed', r.id, e.message); }
  }
  return rows.length;
}

export async function listNotifications(walletId) {
  return db.query('select id, credential_id, kind, message, created_at, read_at from notifications where wallet_id=$1 order by created_at desc limit 100', [walletId]);
}
export const markRead = (walletId) => db.query('update notifications set read_at=now() where wallet_id=$1 and read_at is null', [walletId]);

export async function deleteCredential(wallet, actor, id) {
  const row = await db.one('select id, type, jti from credentials where id=$1 and wallet_id=$2', [id, wallet.id]);
  if (!row) throw notFound('Credential not found');
  await db.query('delete from credentials where id=$1', [id]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'credential.deleted', target: id, detail: { type: row.type, jti: row.jti } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CREDENTIAL_REMOVED', subjectRef: wallet.did, credentialRef: row.jti, data: { credentialType: row.type } });
}

// ------------------------------------------------------------------ receiving: OpenID4VCI (pre-authorised code flow)
export async function readOffer(input) {
  input = String(input || '').trim();
  if (!input) throw bad('Paste the credential offer link', 'no_offer');
  let offer;
  try {
    if (input.startsWith('{')) offer = JSON.parse(input);
    else {
      // openid-credential-offer://, haip-vci://, haip://, eudi-openid4ci:// … or an https link carrying the offer
      const u = new URL(/^https?:\/\//i.test(input) ? input : input.replace(/^[a-z][a-z0-9+.-]*:\/\//i, 'https://offer.invalid/'));
      const embedded = u.searchParams.get('credential_offer');
      const uri = u.searchParams.get('credential_offer_uri');
      if (embedded) offer = JSON.parse(embedded);
      else if (uri) offer = await getJson(uri);
      else offer = await getJson(input);
    }
  } catch (e) {
    throw bad(`Could not read the credential offer: ${e.message}`, 'bad_offer');
  }
  if (!offer?.credential_issuer || !(offer.grants?.[GRANT]?.['pre-authorized_code'] || offer.grants?.authorization_code)) throw bad('Offer is missing the issuer or a grant', 'bad_offer');
  return offer;
}

// Metadata at the RFC 8615 well-known path, falling back to the older path-suffix form
export async function wellKnown(base, name) {
  const u = new URL(base);
  const insert = `${u.origin}/.well-known/${name}${u.pathname === '/' ? '' : u.pathname.replace(/\/+$/, '')}`;
  try { return await getJson(insert); } catch { return getJson(`${base.replace(/\/+$/, '')}/.well-known/${name}`); }
}

// A throwaway P-256 key for DPoP, as a signer
function ephemeralSigner() {
  const k = generateKey('ES256');
  return { alg: 'ES256', publicJwk: k.publicJwk, privateJwk: k.privateJwk, signJwt: (h, p) => signJws(h, p, k.privateJwk) };
}

/**
 * OpenID4VCI 1.0 wallet flow.
 *  - pre-authorised code (with PIN / tx_code if the issuer asks), or authorization code with PAR + PKCE
 *  - DPoP-bound tokens when the issuer supports them; wallet attestation sent to the authorization server
 *  - nonce endpoint, batch issuance (extra copies kept for unlinkable sharing), deferred issuance, notifications
 * options: { format, txCode, copies, flow: 'auto'|'authorization_code', signerUserId }
 */
export async function receiveFromOffer(wallet, actor, member, offerInput, opts = {}) {
  const { signerUserId, txCode, copies = 1, flow = 'auto' } = opts;
  const offer = await readOffer(offerInput);
  const meta = await wellKnown(offer.credential_issuer, 'openid-credential-issuer');
  if (meta.credential_issuer !== offer.credential_issuer) throw bad('Issuer metadata does not match the offer', 'bad_offer');
  const asBase = meta.authorization_servers?.[0] || offer.credential_issuer;
  const as = await wellKnown(asBase, 'oauth-authorization-server').catch(() => ({ token_endpoint: meta.token_endpoint }));

  // choose a configuration: the requested format if offered, else the issuer's first choice
  const ids = offer.credential_configuration_ids || [];
  const confOf = (id) => meta.credential_configurations_supported?.[id];
  const configId = ids.find((id) => confOf(id)?.format === opts.format) || ids[0];
  const conf = confOf(configId);
  if (!conf) throw bad(`Issuer does not describe ${configId}`, 'bad_offer');
  const format = conf.format;
  const typeName = conf.vct ? typeForVct(conf.vct) : conf.doctype ? typeFromDoctype(conf.doctype) : (conf.credential_definition?.type || []).filter((t) => t !== 'VerifiableCredential').pop() || configId.split('.')[0];
  const typeRow = await getType(typeName);
  if (!typeRow) throw bad(`This wallet does not know the credential type ${typeName}. Ask the administrator to register it first.`, 'unknown_type');
  if (!['vc+sd-jwt', 'dc+sd-jwt', 'jwt_vc_json', 'ldp_vc', 'mso_mdoc'].includes(format)) throw bad(`This wallet cannot hold the ${format} format`, 'unsupported_format');

  // who will hold it: the entity, or a named signer (for DSA)
  let holderMemberId = null; let did;
  if (typeRow.holder_kind === 'signer') {
    const targetUser = signerUserId || member.user_id;
    if (targetUser !== member.user_id && member.role !== 'owner') throw forbidden('Only an owner can receive a signing authorisation for someone else');
    const m = await db.one('select sub_did, user_id from wallet_members where wallet_id=$1 and user_id=$2', [wallet.id, targetUser]);
    if (!m) throw bad('That person is not a member of this wallet', 'no_member');
    did = m.sub_did; holderMemberId = m.user_id;
  } else {
    if (member.role === 'viewer') throw forbidden('Viewers cannot receive credentials');
    did = wallet.did;
  }
  // SD-JWT VC (HAIP) holder keys are P-256; the others use the Ed25519 key
  const holderDidUrl = (format === 'dc+sd-jwt' || format === 'mso_mdoc') ? await ensureKey(did, 'ES256', holderMemberId ? 'member' : 'wallet', holderMemberId ? `${wallet.id}:${holderMemberId}` : wallet.id) : `${did}#key-1`;
  const signer = await getSigner(holderDidUrl);

  // ---- token ----
  const dpopOn = (as.dpop_signing_alg_values_supported || []).includes('ES256');
  const dpop = dpopOn ? ephemeralSigner() : null;
  const wantsAttest = (as.token_endpoint_auth_methods_supported || []).includes('attest_jwt_client_auth');
  const attest = async () => (wantsAttest ? attestationHeaders(wallet, as.issuer || asBase) : {});
  const preAuth = offer.grants?.[GRANT];
  let tokenBody;
  if (preAuth && flow !== 'authorization_code') {
    if (preAuth.tx_code && !txCode) throw bad(`The issuer requires a PIN: ${preAuth.tx_code.description || 'enter the code you were given'}`, 'tx_code_required', { txCode: preAuth.tx_code });
    tokenBody = { grant_type: GRANT, 'pre-authorized_code': preAuth['pre-authorized_code'], ...(txCode ? { tx_code: String(txCode) } : {}), client_id: config.walletClientId };
  } else {
    const ac = offer.grants?.authorization_code;
    if (!ac || !as.pushed_authorization_request_endpoint || !as.authorization_endpoint) throw bad('The offer has no grant this wallet can use', 'bad_offer');
    const verifier = randomToken(48);
    const state = randomToken(16);
    const redirectUri = `${config.origin}/wallet/callback`;
    const par = await httpRequest(as.pushed_authorization_request_endpoint, { method: 'POST', form: true, headers: await attest(), body: {
      response_type: 'code', client_id: config.walletClientId, redirect_uri: redirectUri, code_challenge: sha256b64u(verifier), code_challenge_method: 'S256', state,
      issuer_state: ac.issuer_state || '', authorization_details: JSON.stringify([{ type: 'openid_credential', credential_configuration_id: configId }]) } });
    if (par.status >= 300 || !par.json?.request_uri) throw bad(`Issuer refused the authorization request: ${par.json?.error_description || par.status}`, 'offer_refused');
    // The issuer's sign-in page. A real issuer shows a login here; the test issuer accepts the offer's issuer_state.
    const auth = await httpRequest(`${as.authorization_endpoint}?client_id=${encodeURIComponent(config.walletClientId)}&request_uri=${encodeURIComponent(par.json.request_uri)}`);
    const loc = auth.headers?.location;
    if (!loc) throw bad('The issuer needs you to sign in on its own site. Open the offer there.', 'interactive_login_required');
    const back = new URL(loc);
    if (back.searchParams.get('state') !== state) throw bad('Authorization response state does not match', 'bad_state');
    if (back.searchParams.get('error') || !back.searchParams.get('code')) throw bad(`Issuer did not authorise: ${back.searchParams.get('error') || 'no code'}`, 'offer_refused');
    tokenBody = { grant_type: 'authorization_code', code: back.searchParams.get('code'), code_verifier: verifier, redirect_uri: redirectUri, client_id: config.walletClientId };
  }
  const tokenUrl = as.token_endpoint || meta.token_endpoint;
  const tr = await httpRequest(tokenUrl, { method: 'POST', form: true, headers: { ...(await attest()), ...(dpop ? { DPoP: makeDpop(dpop, { htm: 'POST', htu: tokenUrl }) } : {}) }, body: tokenBody });
  if (tr.status !== 200 || !tr.json?.access_token) throw bad(`Issuer refused the offer: ${tr.json?.error_description || tr.json?.error || tr.status}`, tr.json?.error === 'invalid_grant' ? 'offer_refused' : 'offer_refused');
  const access = tr.json.access_token;
  const isDpop = tr.json.token_type === 'DPoP';
  const authH = (url) => ({ authorization: `${isDpop ? 'DPoP' : 'Bearer'} ${access}`, ...(isDpop ? { DPoP: makeDpop(dpop, { htm: 'POST', htu: url, accessToken: access }) } : {}) });

  // ---- proofs (fresh nonce), batch ----
  let nonce = tr.json.c_nonce;
  if (meta.nonce_endpoint) nonce = (await httpRequest(meta.nonce_endpoint, { method: 'POST', body: {} })).json?.c_nonce || nonce;
  const n = Math.max(1, Math.min(Number(copies) || 1, meta.batch_credential_issuance?.batch_size || 1, 10));
  const proofs = Array.from({ length: n }, () => signer.signJwt({ typ: 'openid4vci-proof+jwt' }, { iss: config.walletClientId, aud: offer.credential_issuer, iat: nowSec(), nonce }));
  const cr = await httpRequest(meta.credential_endpoint, { method: 'POST', headers: authH(meta.credential_endpoint), body: { credential_configuration_id: configId, proofs: { jwt: proofs } } });
  await audit({ walletId: wallet.id, actor: actor.email, action: 'credential.offer_redeemed', target: offer.credential_issuer, detail: { type: typeName, format, holder: holderDidUrl, flow: tokenBody.grant_type, dpop: isDpop, copies: n } });

  if (cr.status === 202 && cr.json?.transaction_id) {
    const id = uuid();
    await db.query(`insert into pending_credentials(id,wallet_id,actor_user_id,holder_member_id,issuer_base,deferred_endpoint,transaction_id,access_token_enc,dpop_key_enc,format,type,holder_did_url,next_try_at)
      values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, [id, wallet.id, actor.id, holderMemberId, offer.credential_issuer, meta.deferred_credential_endpoint, cr.json.transaction_id,
      encrypt(JSON.stringify({ access, type: tr.json.token_type, notification: meta.notification_endpoint })), dpop ? encrypt(JSON.stringify(dpop.privateJwk)) : null, format, typeName, holderDidUrl, new Date(Date.now() + (cr.json.interval || 5) * 1000)]);
    await addNotification(wallet.id, null, 'received', `${typeRow.display_name}: the issuer is still preparing it. The wallet will collect it automatically.`);
    return { pending: true, pendingId: id, interval: cr.json.interval || 5 };
  }
  const list = (cr.json?.credentials || []).map((c) => c.credential);
  if (cr.status !== 200 || !list.length) throw bad(`Issuer did not issue the credential: ${cr.json?.error_description || cr.json?.error || cr.status}`, 'issue_failed');
  const stored = await storeCredential(wallet, actor, list[0], { holderMemberId, source: 'issuance', batch: list.slice(1), notificationId: cr.json.notification_id || null, issuerBase: offer.credential_issuer });
  if (cr.json.notification_id && meta.notification_endpoint) {
    httpRequest(meta.notification_endpoint, { method: 'POST', headers: authH(meta.notification_endpoint), body: { notification_id: cr.json.notification_id, event: 'credential_accepted' } }).catch(() => {});
  }
  return stored;
}

// Collect credentials the issuer deferred (called on a timer and from the screen).
export async function collectDeferred(walletId = null) {
  const rows = await db.query(`select * from pending_credentials where status='waiting' and next_try_at <= now() ${walletId ? 'and wallet_id=$1' : ''} order by created_at limit 20`, walletId ? [walletId] : []);
  let got = 0;
  for (const p of rows) {
    try {
      const t = JSON.parse(decrypt(p.access_token_enc));
      const dpop = p.dpop_key_enc ? (() => { const k = JSON.parse(decrypt(p.dpop_key_enc)); return { publicJwk: publicOnly(k), signJwt: (h, b) => signJws(h, b, k) }; })() : null;
      const h = (url) => ({ authorization: `${t.type === 'DPoP' ? 'DPoP' : 'Bearer'} ${t.access}`, ...(t.type === 'DPoP' ? { DPoP: makeDpop(dpop, { htm: 'POST', htu: url, accessToken: t.access }) } : {}) });
      const r = await httpRequest(p.deferred_endpoint, { method: 'POST', headers: h(p.deferred_endpoint), body: { transaction_id: p.transaction_id } });
      if (r.status === 202) { await db.query('update pending_credentials set next_try_at=$2 where id=$1', [p.id, new Date(Date.now() + (r.json?.interval || 5) * 1000)]); continue; }
      const list = (r.json?.credentials || []).map((c) => c.credential);
      if (r.status !== 200 || !list.length) throw new Error(r.json?.error_description || r.json?.error || `status ${r.status}`);
      const wallet = await db.one('select * from wallets where id=$1', [p.wallet_id]);
      const actor = (await db.one('select id, email from users where id=$1', [p.actor_user_id])) || { email: 'wallet' };
      await storeCredential(wallet, actor, list[0], { holderMemberId: p.holder_member_id, source: 'issuance', batch: list.slice(1), notificationId: r.json.notification_id || null, issuerBase: p.issuer_base });
      await db.query("update pending_credentials set status='received' where id=$1", [p.id]);
      if (r.json.notification_id && t.notification) httpRequest(t.notification, { method: 'POST', headers: h(t.notification), body: { notification_id: r.json.notification_id, event: 'credential_accepted' } }).catch(() => {});
      got++;
    } catch (e) {
      await db.query("update pending_credentials set status='failed', note=$2 where id=$1", [p.id, e.message.slice(0, 300)]);
    }
  }
  return { collected: got };
}
export const listPending = (walletId) => db.query('select id, type, format, issuer_base, status, note, created_at, next_try_at from pending_credentials where wallet_id=$1 order by created_at desc limit 50', [walletId]);

// A credential obtained elsewhere (another wallet, a file). Accepted only if it is bound to a key held here.
export async function importCredential(wallet, actor, token) {
  return storeCredential(wallet, actor, String(token).trim(), { source: 'import' });
}

// Split what another wallet or app exported into single credentials:
// a JSON list, a W3C VP (JSON-LD or JWT), an OpenID4VCI credential response ({credentials:[{credential}]}), or one per line.
export function splitImport(input) {
  const t = String(input || '').trim();
  if (!t) return [];
  if (t.startsWith('[') || t.startsWith('{')) {
    let v;
    try { v = JSON.parse(t); } catch { return [t]; }
    const flat = (x) => {
      if (Array.isArray(x)) return x.flatMap(flat);
      if (x && typeof x === 'object') {
        if (x.verifiableCredential) return [].concat(x.verifiableCredential).flatMap(flat);
        if (x.credentials) return [].concat(x.credentials).flatMap(flat);
        if (x.credential && !x.proof) return flat(x.credential);
        return [x];
      }
      return typeof x === 'string' ? [x] : [];
    };
    return flat(v);
  }
  const lines = t.split(/\s+/).filter(Boolean);
  const out = [];
  for (const l of lines) {
    try {
      const p = parseJwt(l.split('~')[0]);
      if (p.payload.vp?.verifiableCredential && !l.includes('~')) { out.push(...[].concat(p.payload.vp.verifiableCredential)); continue; }
    } catch { /* not a JWT */ }
    out.push(l);
  }
  return out;
}

export async function importMany(wallet, actor, input) {
  const items = splitImport(input);
  if (!items.length) throw bad('Nothing to import', 'empty');
  const results = [];
  for (const it of items) {
    try { results.push({ ok: true, credential: await storeCredential(wallet, actor, it, { source: 'import' }) }); } catch (e) {
      if (items.length === 1) throw e;
      results.push({ ok: false, error: e.message, code: e.code });
    }
  }
  return results;
}
export { present as presentRow };
