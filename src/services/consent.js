import { companion } from '../lib/pq.js';
import { db, j } from '../db.js';
import { config } from '../config.js';
import { getSigner } from '../lib/keystore.js';
import { parseJwt } from '../lib/crypto.js';
import { uuid, bad, notFound, nowSec, sha256b64u } from '../lib/util.js';
import { audit } from './audit.js';
import { emit } from './btnEvents.js';
import { sendNotice } from './notify.js';

// ----------------------------------------------------------------------------
// CONSENT (BTN Consent-based Disclosure Management, "BTN-CDM/1.0").
//
// A consent is the holder's recorded, signed permission for ONE verifier, for ONE purpose,
// over a stated set of credentials and details, for a stated time, with stated limits.
// Every consent produces a signed CONSENT RECEIPT (JWT, typ btn-consent+jwt) signed by the
// person who gave it (their sub-DID), and a CONSENT_GRANTED event to the BTN Consent Registry,
// so a verifier can always check whether it is still active.
//
// Aligned with: ISO/IEC TS 27560 (consent record), Kantara Consent Receipt, India DPDP Act 2023
// (free, specific, informed, unambiguous, withdrawable as easily as given), DEPA consent artefact.
// ----------------------------------------------------------------------------

export const CONSENT_TYPES = {
  one_time: { label: 'Just this once', help: 'The verifier may use what you share for this purpose only. It cannot ask again under this consent. It must delete the data after the retention period.' },
  time_bound: { label: 'For a set period', help: 'The verifier may rely on what you share until the end date (for example during a loan assessment). You are told of changes if you allow updates.' },
  standing: { label: 'Standing permission', help: 'The verifier may ask again during the period, up to a number of times, for the same details and purpose. Your wallet answers automatically and tells you each time.' },
};

export const PURPOSE_CODES = {
  INVOICE_FINANCING: 'Invoice financing',
  CREDIT_ASSESSMENT: 'Credit assessment',
  KYC_ONBOARDING: 'Customer onboarding (KYC / KYB)',
  TRADE_DUE_DILIGENCE: 'Trade partner due diligence',
  EXPORT_INCENTIVE: 'Export incentive or scheme claim',
  REGULATORY_COMPLIANCE: 'Regulatory compliance',
  AUDIT: 'Audit',
  INSURANCE: 'Trade or credit insurance',
  LOGISTICS: 'Logistics and shipping',
  OTHER: 'Other (see purpose text)',
};

const DAY = 86400000;
const MAX_DAYS = 366;
const asDate = (v) => (v ? new Date(v) : null);

/**
 * Turn what the person chose (and what the verifier asked for) into checked consent terms.
 * input:  { type, validFrom, validUntil, maxUses, retentionDays, thirdParty, crossBorder, purposeCode, allowUpdates }
 * asked:  the verifier's consent_request from its signed request (or null)
 */
export function normaliseTerms(input = {}, { asked = null, purposeCode = null, updatesOffered = false } = {}) {
  const now = new Date();
  const type = input.type || asked?.type || 'one_time';
  if (!CONSENT_TYPES[type]) throw bad(`Unknown consent type ${type}`, 'bad_consent');
  const pc = (input.purposeCode || purposeCode || asked?.purpose_code || 'OTHER').toUpperCase();
  const code = PURPOSE_CODES[pc] ? pc : 'OTHER';
  let retention = Number(input.retentionDays ?? asked?.retention_days ?? 90);
  if (!Number.isFinite(retention) || retention < 1) retention = 1;
  retention = Math.min(Math.round(retention), MAX_DAYS);

  let validFrom = now;
  let validUntil;
  let maxUses = null;
  if (type === 'one_time') {
    validUntil = new Date(now.getTime() + retention * DAY);
    maxUses = 1;
  } else {
    const fallback = new Date(now.getTime() + (Number(asked?.period_days) || 90) * DAY);
    validUntil = asDate(input.validUntil) || fallback;
    if (Number.isNaN(validUntil.getTime())) throw bad('The end date is not a valid date', 'bad_consent');
    if (type === 'standing' && input.validFrom) {
      validFrom = asDate(input.validFrom);
      if (Number.isNaN(validFrom.getTime())) throw bad('The start date is not a valid date', 'bad_consent');
      if (validFrom < now) validFrom = now;
    }
    if (validUntil <= validFrom) throw bad('The end date must be after the start date', 'bad_consent');
    if (validUntil.getTime() - now.getTime() > MAX_DAYS * DAY) throw bad('A consent can last at most one year', 'bad_consent');
    if (type === 'time_bound' && input.retentionDays == null) retention = Math.max(1, Math.ceil((validUntil.getTime() - now.getTime()) / DAY));
    if (type === 'standing') {
      maxUses = Math.round(Number(input.maxUses ?? asked?.max_uses ?? 12));
      if (!Number.isFinite(maxUses) || maxUses < 1 || maxUses > 100) throw bad('Number of uses must be between 1 and 100', 'bad_consent');
    }
  }
  // what the verifier asked for limits what you can grant: never more than asked
  if (asked?.max_uses && maxUses && maxUses > Number(asked.max_uses)) maxUses = Number(asked.max_uses);
  return {
    type, purposeCode: code, validFrom, validUntil, maxUses, retentionDays: retention,
    thirdParty: !!input.thirdParty, crossBorder: !!input.crossBorder,
    allowUpdates: !!(input.allowUpdates && updatesOffered), legalBasis: 'consent',
  };
}

/**
 * Record a consent and sign its receipt.
 * credentials: [{credentialId, type, jti, shared:[claim names]}]
 */
export async function createConsent({ wallet, member, actorUser, verifier, purpose, terms, credentials, authority = null, channel = 'request',
  nonce = null, responseUri = null, notifyUrl = null, parentId = null, status = 'granted', scope = null }) {
  const id = uuid();
  const grantorDid = member.sub_did;
  const statusUri = `${config.btnRegistryUrl}/consents/${id}`;
  const data = credentials.map((c) => ({ type: c.type, credential: c.jti, claims: c.shared }));
  const standingScope = terms.type === 'standing' ? (scope || { credentials: credentials.map((c) => ({ type: c.type, claims: c.shared })) }) : null;
  const receiptPayload = {
    iss: grantorDid, sub: wallet.did, aud: verifier.did, jti: id, iat: nowSec(),
    nbf: Math.floor(terms.validFrom.getTime() / 1000), exp: Math.floor(terms.validUntil.getTime() / 1000),
    consent: {
      spec: 'BTN-CDM/1.0', type: terms.type, purpose, purposeCode: terms.purposeCode, legalBasis: terms.legalBasis,
      controller: { did: verifier.did, name: verifier.name }, principal: { did: wallet.did, name: wallet.name },
      grantedBy: { did: grantorDid, role: member.role, designation: member.designation || null },
      data, ...(standingScope ? { scope: standingScope } : {}),
      validFrom: terms.validFrom.toISOString(), validUntil: terms.validUntil.toISOString(),
      maxUses: terms.maxUses, retentionDays: terms.retentionDays,
      thirdPartySharing: terms.thirdParty, crossBorderTransfer: terms.crossBorder, updateNotifications: terms.allowUpdates,
      ...(authority ? { signedUnder: { dsa: authority.dsaJti, delegate: authority.delegateDid } } : {}),
      withdrawal: { how: 'In the holder\'s wallet under "Permissions given", at any time, free of charge', statusUri },
      channel,
    },
  };
  const signer = await getSigner(`${grantorDid}#key-1`);
  const receiptJwt = signer.signJwt({ typ: 'btn-consent+jwt' }, receiptPayload);
  const receiptPq = await companion(receiptJwt, grantorDid); // ML-DSA-65 companion signature (quantum-safe)
  const receiptHash = sha256b64u(receiptJwt);
  const categories = [...new Set(credentials.map((c) => c.type))];

  await db.query(
    `insert into consents(id,wallet_id,actor_user_id,verifier_id,verifier_name,purpose,credential_ids,disclosed,nonce,response_uri,notify_url,allow_updates,status,expires_at,
      consent_type,purpose_code,valid_from,max_uses,retention_days,third_party,cross_border,legal_basis,data_categories,scope,grantor_member_id,grantor_did,channel,receipt_jwt,receipt_hash,parent_id,receipt_pq)
     values($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23::jsonb,$24::jsonb,$25,$26,$27,$28,$29,$30,$31::jsonb)`,
    [id, wallet.id, actorUser.id, verifier.did, verifier.name, purpose || '', j(credentials.map((c) => c.credentialId)),
      j({ credentials: credentials.map((c) => ({ credentialId: c.credentialId, type: c.type, jti: c.jti, shared: c.shared, queryId: c.queryId })), authority }),
      nonce, responseUri, terms.allowUpdates ? notifyUrl : null, terms.allowUpdates && !!notifyUrl, status, terms.validUntil,
      terms.type, terms.purposeCode, terms.validFrom, terms.maxUses, terms.retentionDays, terms.thirdParty, terms.crossBorder, terms.legalBasis,
      j(categories), standingScope ? j(standingScope) : null, member.user_id, grantorDid, channel, receiptJwt, receiptHash, parentId, receiptPq ? j(receiptPq) : null]);

  if (!parentId) {
    await emit({
      actorDid: wallet.did, walletId: wallet.id, type: 'CONSENT_GRANTED', subjectRef: wallet.did, consentRef: id,
      data: { verifier: verifier.did, consentType: terms.type, purposeCode: terms.purposeCode, validFrom: terms.validFrom.toISOString(), validUntil: terms.validUntil.toISOString(),
        maxUses: terms.maxUses, retentionDays: terms.retentionDays, thirdParty: terms.thirdParty, crossBorder: terms.crossBorder, updates: terms.allowUpdates,
        receiptHash, credentialTypes: categories, channel },
    });
  }
  await audit({ walletId: wallet.id, actor: actorUser.email || actorUser.label || 'wallet', action: 'consent.granted', target: id,
    detail: { verifier: verifier.did, type: terms.type, purposeCode: terms.purposeCode, until: terms.validUntil, maxUses: terms.maxUses, channel, parent: parentId } });
  return { id, receiptJwt, receiptHash, receiptPq };
}

// ---------------------------------------------------------------- standing consents
const activeStanding = (c, now = new Date()) => c.consent_type === 'standing' && c.status === 'granted'
  && (!c.valid_from || new Date(c.valid_from) <= now) && (!c.expires_at || new Date(c.expires_at) > now)
  && (c.max_uses == null || c.use_count < c.max_uses);

// Does a standing consent cover this request? Every REQUIRED item, and every required detail in it, must be in scope.
export function covers(c, dcql, purposeCode) {
  if (!c.scope?.credentials) return false;
  if (c.purpose_code && purposeCode && c.purpose_code !== purposeCode) return false;
  for (const q of dcql.credentials || []) {
    const s = c.scope.credentials.find((x) => x.type === q.type);
    if (!s) { if (q.required === false) continue; return false; }
    for (const cl of q.claims || []) if (cl.required !== false && !s.claims.includes(cl.name)) return false;
  }
  return true;
}
export async function findStanding(walletId, verifierDid, dcql, purposeCode) {
  const rows = await db.query("select * from consents where wallet_id=$1 and verifier_id=$2 and consent_type='standing' and status='granted' and parent_id is null order by created_at desc", [walletId, verifierDid]);
  return rows.find((c) => activeStanding(c) && covers(c, dcql, purposeCode)) || null;
}

// Count one use of a standing consent. Returns false if it cannot be used any more (race-safe).
export async function useStanding(wallet, c, detail = {}) {
  const r = await db.one("update consents set use_count=use_count+1, last_used_at=now() where id=$1 and status='granted' and (max_uses is null or use_count < max_uses) returning use_count, max_uses", [c.id]);
  if (!r) return false;
  await db.query('insert into consent_uses(consent_id,channel,detail) values($1,$2,$3::jsonb)', [c.id, 'standing_auto', j(detail)]);
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CONSENT_USED', subjectRef: wallet.did, consentRef: c.id, data: { useCount: r.use_count, maxUses: r.max_uses } });
  if (r.max_uses != null && r.use_count >= r.max_uses) {
    await db.query("update consents set status='exhausted' where id=$1", [c.id]);
    await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CONSENT_EXHAUSTED', subjectRef: wallet.did, consentRef: c.id, data: { maxUses: r.max_uses } });
  }
  return true;
}

// ---------------------------------------------------------------- viewing and managing
const effectiveStatus = (c) => (c.status === 'granted' && c.expires_at && new Date(c.expires_at) < new Date() ? 'expired' : c.status);
const shape = (c) => ({
  id: c.id, verifier: c.verifier_name, verifierId: c.verifier_id, purpose: c.purpose, purposeCode: c.purpose_code, purposeLabel: PURPOSE_CODES[c.purpose_code] || null,
  type: c.consent_type, typeLabel: CONSENT_TYPES[c.consent_type]?.label || c.consent_type, status: effectiveStatus(c), channel: c.channel, parentId: c.parent_id,
  createdAt: c.created_at, validFrom: c.valid_from || c.created_at, expiresAt: c.expires_at, revokedAt: c.revoked_at, lastUsedAt: c.last_used_at,
  maxUses: c.max_uses, useCount: c.use_count, retentionDays: c.retention_days, thirdParty: c.third_party, crossBorder: c.cross_border,
  allowUpdates: c.allow_updates, disclosed: c.disclosed, responseStatus: c.response_status, receiptHash: c.receipt_hash, dataCategories: c.data_categories,
});
export async function listConsents(walletId) {
  const rows = await db.query('select * from consents where wallet_id=$1 order by created_at desc limit 300', [walletId]);
  return rows.map(shape);
}
export async function getConsent(walletId, id) {
  const c = await db.one('select * from consents where id=$1 and wallet_id=$2', [id, walletId]);
  if (!c) throw notFound('Consent not found');
  const uses = await db.query('select used_at, channel, detail from consent_uses where consent_id=$1 order by id desc limit 100', [id]);
  const children = await db.query('select * from consents where parent_id=$1 order by created_at desc limit 100', [id]);
  let receipt = null;
  try { receipt = c.receipt_jwt ? parseJwt(c.receipt_jwt) : null; } catch { /* old consent without receipt */ }
  const events = await db.query('select event_type, occurred_at, delivery, receipt from btn_events where consent_ref=$1 and wallet_id=$2 order by seq asc', [id, walletId]);
  return { ...shape(c), receiptJwt: c.receipt_jwt, receiptPq: c.receipt_pq || null, receipt: receipt && { header: receipt.header, payload: receipt.payload }, uses, shares: children.map(shape),
    registry: { statusUri: `${config.btnRegistryUrl}/consents/${id}`, events: events.map((e) => ({ type: e.event_type, at: e.occurred_at, delivery: e.delivery, seq: e.receipt?.seq ?? null })) } };
}

export async function revokeConsent(wallet, actor, id) {
  const c = await db.one('select * from consents where id=$1 and wallet_id=$2', [id, wallet.id]);
  if (!c) throw notFound('Consent not found');
  if (c.status !== 'granted') throw bad('This consent is not active', 'not_active');
  await db.query("update consents set status='revoked', revoked_at=now() where id=$1 or parent_id=$1", [id]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'consent.revoked', target: id, detail: { verifier: c.verifier_name } });
  const root = c.parent_id || c.id;
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CONSENT_REVOKED', subjectRef: wallet.did, consentRef: root, data: { consentType: c.consent_type } });
  if (c.channel === 'proof_link') await db.query("update proofs set status='revoked', revoked_at=now() where consent_id=$1 and status='active'", [id]);
  if (c.notify_url) await sendNotice(c, { event: 'consent.revoked', message: 'The holder withdrew consent for this credential to be relied on.' });
}

// Periodic: mark consents whose period has ended, and tell the registry.
export async function expireDue() {
  const rows = await db.query("update consents set status='expired' where status='granted' and expires_at < now() and parent_id is null returning id, wallet_id, consent_type");
  for (const r of rows) {
    const w = await db.one('select id, did from wallets where id=$1', [r.wallet_id]);
    await emit({ actorDid: w.did, walletId: w.id, type: 'CONSENT_EXPIRED', subjectRef: w.did, consentRef: r.id, data: { consentType: r.consent_type } });
  }
  await db.query("update consents set status='expired' where status='granted' and expires_at < now()");
  return rows.length;
}
