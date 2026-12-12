import { verifyCompanion } from '../lib/pq.js';
import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, forbidden, notFound, randomToken, sha256b64u } from '../lib/util.js';
import { encrypt, decrypt, parseJwt } from '../lib/crypto.js';
import { getSigner } from '../lib/keystore.js';
import { buildPresentation } from './present.js';
import { getType } from './credentialTypes.js';
import { refreshStatus, presentRow } from './vault.js';
import { verifyCredential } from './verify.js';
import { createConsent, normaliseTerms } from './consent.js';
import { emit, docKeyFor } from './btnEvents.js';
import { audit } from './audit.js';

// ----------------------------------------------------------------------------
// PROOFS: presentations the HOLDER creates, without being asked.
//
// The person picks credentials, ticks only the details to show, says who it is for
// (a named verifier DID, or anyone with the link), why, and for how long.
// The wallet builds an SD-JWT presentation per credential with a key-binding JWT whose
// audience and nonce tie it to THIS proof, records a signed consent, and gives a link.
// Whoever opens the link can verify it on the public "Check a proof" page.
// ----------------------------------------------------------------------------

const proofAud = (id) => `${config.origin}/proofs/${id}`;
const shareLink = (id, k) => `${config.origin}/#/proof/${id}?k=${k}`;

export async function createProof(wallet, actor, member, { items, audienceDid, audienceName, purpose, purposeCode, consentType = 'one_time', validUntil, validHours, maxViews, thirdParty, crossBorder }) {
  if (member.role === 'viewer') throw forbidden('Viewers cannot share credentials');
  if (!purpose?.trim()) throw bad('Say what this proof is for', 'no_purpose');
  if (!Array.isArray(items) || !items.length || items.length > 10) throw bad('Choose between 1 and 10 credentials', 'bad_items');
  if (audienceDid && !/^did:[a-z0-9]+:.+/.test(audienceDid)) throw bad('Recipient must be a DID, or leave it empty for "anyone with the link"', 'bad_audience');
  if (!['one_time', 'time_bound'].includes(consentType)) throw bad('A proof link is either "just this once" or "for a set period"', 'bad_consent');

  const hours = Number(validHours);
  const until = validUntil ? new Date(validUntil) : new Date(Date.now() + (Number.isFinite(hours) && hours > 0 ? Math.min(hours, 24 * 366) : 72) * 3600000);
  if (Number.isNaN(until.getTime()) || until <= new Date()) throw bad('The link must be valid until a future date', 'bad_expiry');
  const views = maxViews == null || maxViews === '' ? null : Math.round(Number(maxViews));
  if (views != null && (!Number.isFinite(views) || views < 1 || views > 1000)) throw bad('Number of views must be between 1 and 1000', 'bad_views');

  const id = uuid();
  const nonce = randomToken(16);
  const aud = audienceDid || proofAud(id);
  const vp = {};
  const chosen = [];
  let authority = null;
  for (const [i, it] of items.entries()) {
    let row = await db.one('select * from credentials where id=$1 and wallet_id=$2', [it.credentialId, wallet.id]);
    if (!row) throw notFound('Credential not found');
    await refreshStatus(row.id, { actor: actor.email }).catch(() => {});
    row = await db.one('select * from credentials where id=$1', [row.id]);
    if (row.status !== 'valid' || !row.is_current) throw bad(`${row.type} is ${row.is_current ? row.status : 'not the current version'} and cannot be shared`, 'credential_unusable');
    const typeRow = await getType(row.type);
    if (typeRow.holder_kind === 'signer' && row.holder_member_id !== member.user_id) throw forbidden('You can only share a DSA issued to you');
    const c = presentRow(row);
    const sd = typeRow.sd_claims || [];
    const reveal = [...new Set((it.reveal || []).filter((n) => sd.includes(n) && n in c.claims))];
    const qid = `c${i + 1}`;
    const built = await buildPresentation(row, c.claims, sd, { reveal, aud, nonce });
    vp[qid] = [built.vp];
    const shown = built.shown;
    chosen.push({ queryId: qid, credentialId: row.id, type: row.type, jti: row.jti, shared: shown, docClaims: c.claims });
    if (typeRow.holder_kind === 'signer') authority = { dsaCredentialId: row.id, dsaJti: row.jti, delegateUserId: member.user_id, delegateDid: member.sub_did };
  }

  const terms = normaliseTerms({ type: consentType, validUntil: until, retentionDays: consentType === 'one_time' ? Math.max(1, Math.ceil((until - Date.now()) / 86400000)) : undefined, purposeCode, thirdParty, crossBorder });
  if (consentType === 'one_time') terms.validUntil = until;
  const verifier = { did: audienceDid || `urn:btn:anyone-with-link:${id}`, name: audienceName?.trim() || (audienceDid ? audienceDid : 'Anyone with the link') };
  const consent = await createConsent({ wallet, member, actorUser: actor, verifier, purpose: purpose.trim(), terms, credentials: chosen, authority, channel: 'proof_link', nonce });

  const k = randomToken(24);
  await db.query(
    `insert into proofs(id,wallet_id,created_by,audience,audience_name,purpose,nonce,access_hash,vp_enc,summary,consent_id,max_views,expires_at)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13)`,
    [id, wallet.id, actor.id, audienceDid || 'anyone', verifier.name, purpose.trim(), nonce, sha256b64u(k),
      encrypt(JSON.stringify({ vp_token: vp, consent_receipt: consent.receiptJwt, ...(consent.receiptPq ? { consent_receipt_pq: consent.receiptPq } : {}), aud })), j({ credentials: chosen.map(({ docClaims, ...c }) => c), consentType }), consent.id, views, until]);
  for (const c of chosen) {
    const { docKey, docType } = docKeyFor(c.type, c.docClaims);
    await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'PROOF_CREATED', subjectRef: wallet.did, credentialRef: c.jti, docKey, docType, consentRef: consent.id,
      data: { credentialTypes: [c.type], claimCount: c.shared.length, audienceKind: audienceDid ? 'named' : 'anyone', expiresAt: until.toISOString() } });
  }
  await audit({ walletId: wallet.id, actor: actor.email, action: 'proof.created', target: id, detail: { audience: verifier.did, purpose, credentials: chosen.map((c) => ({ type: c.type, shared: c.shared })) } });
  return { id, link: shareLink(id, k), apiUrl: `${config.origin}/proofs/${id}?k=${k}`, expiresAt: until.toISOString(), consentId: consent.id, audience: verifier.did };
}

// ---------------------------------------------------------------- public: open and verify
async function openRow(id, k) {
  const p = await db.one('select * from proofs where id=$1', [id]);
  if (!p || !k || sha256b64u(String(k)) !== p.access_hash) throw notFound('Proof not found');
  if (p.status === 'active' && new Date(p.expires_at) < new Date()) { await db.query("update proofs set status='expired' where id=$1", [id]); p.status = 'expired'; }
  if (p.status !== 'active') throw bad(p.status === 'revoked' ? 'The holder has withdrawn this proof' : 'This proof link has expired', p.status === 'revoked' ? 'proof_revoked' : 'proof_expired');
  if (p.max_views != null && p.views >= p.max_views) throw bad('This proof link has been used the allowed number of times', 'proof_used_up');
  const consent = await db.one('select status from consents where id=$1', [p.consent_id]);
  if (consent && consent.status !== 'granted') throw bad('The holder has withdrawn consent for this proof', 'proof_revoked');
  return p;
}

// Raw package for machines (another wallet, a bank system).
export async function getProof(id, k) {
  const p = await openRow(id, k);
  await countView(p);
  const body = JSON.parse(decrypt(p.vp_enc));
  const w = await db.one('select did, name from wallets where id=$1', [p.wallet_id]);
  return { format: 'btn-proof/1.0', id: p.id, holder: w.did, holderName: w.name, purpose: p.purpose, audience: p.audience, aud: body.aud, nonce: p.nonce,
    expiresAt: p.expires_at, vp_token: body.vp_token, consent_receipt: body.consent_receipt, ...(body.consent_receipt_pq ? { consent_receipt_pq: body.consent_receipt_pq } : {}) };
}

// Verified view for people (public "Check a proof" page).
export async function verifyProof(id, k) {
  const pkg = await getProof(id, k);
  return { ...(await verifyPackage(pkg)), purpose: pkg.purpose, holder: pkg.holder, holderName: pkg.holderName, expiresAt: pkg.expiresAt, audience: pkg.audience };
}

// Verify any proof package (pasted by hand, or from getProof).
export async function verifyPackage(pkg) {
  if (!pkg?.vp_token || typeof pkg.vp_token !== 'object') throw bad('No presentation (vp_token) found', 'bad_package');
  if (!pkg.aud || !pkg.nonce) throw bad('The package needs aud and nonce to check it was made for this proof', 'bad_package');
  const results = [];
  for (const [qid, list] of Object.entries(pkg.vp_token)) {
    const tok = [].concat(list)[0];
    const r = await verifyCredential(tok, { expectKb: { aud: pkg.aud, nonce: pkg.nonce }, partial: true, strictStatus: true });
    const holder = r.holderDid?.split('#')[0];
    if (pkg.holder && holder) {
      const same = holder === pkg.holder || holder.startsWith(`${pkg.holder}:users:`);
      r.checks.push({ id: 'same_holder', label: 'Belongs to the wallet that shared it', ok: same, detail: `Bound to ${holder}` });
    }
    const ok = r.checks.every((c) => c.ok || c.warn);
    results.push({ id: qid, type: r.type, ok, status: ok ? r.status : (r.status === 'valid' ? 'invalid' : r.status), issuer: r.issuer, issuerName: r.trust?.name || null,
      shared: r.subject || {}, validUntil: r.validUntil, checks: r.checks });
  }
  let consent = null;
  if (pkg.consent_receipt) {
    try {
      const c = parseJwt(pkg.consent_receipt);
      consent = { type: c.payload.consent?.type, purposeCode: c.payload.consent?.purposeCode, validUntil: c.payload.consent?.validUntil, retentionDays: c.payload.consent?.retentionDays,
        thirdPartySharing: c.payload.consent?.thirdPartySharing, grantedBy: c.payload.consent?.grantedBy?.did, statusUri: c.payload.consent?.withdrawal?.statusUri };
      const pqc = await verifyCompanion(pkg.consent_receipt, pkg.consent_receipt_pq || null, { expectDid: c.payload.iss });
      consent.postQuantum = pqc.present ? (pqc.ok ? pqc.alg : 'invalid') : null;
    } catch { consent = { error: 'consent receipt unreadable' }; }
  }
  return { ok: results.length > 0 && results.every((r) => r.ok), credentials: results, consent };
}

async function countView(p) {
  const r = await db.one('update proofs set views=views+1 where id=$1 returning views', [p.id]);
  const w = await db.one('select id, did from wallets where id=$1', [p.wallet_id]);
  await emit({ actorDid: w.did, walletId: w.id, type: 'PROOF_OPENED', subjectRef: w.did, consentRef: p.consent_id, data: { views: r.views } });
}

// ---------------------------------------------------------------- holder: list and withdraw
export async function listProofs(walletId) {
  await db.query("update proofs set status='expired' where wallet_id=$1 and status='active' and expires_at < now()", [walletId]);
  const rows = await db.query('select id, audience, audience_name, purpose, summary, consent_id, max_views, views, status, expires_at, created_at, revoked_at from proofs where wallet_id=$1 order by created_at desc limit 200', [walletId]);
  return rows;
}
export async function revokeProof(wallet, actor, id) {
  const p = await db.one('select * from proofs where id=$1 and wallet_id=$2', [id, wallet.id]);
  if (!p) throw notFound('Proof not found');
  if (p.status !== 'active') throw bad('This proof is not active', 'not_active');
  await db.query("update proofs set status='revoked', revoked_at=now() where id=$1", [id]);
  await db.query("update consents set status='revoked', revoked_at=now() where id=$1 and status='granted'", [p.consent_id]);
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'PROOF_REVOKED', subjectRef: wallet.did, consentRef: p.consent_id });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CONSENT_REVOKED', subjectRef: wallet.did, consentRef: p.consent_id, data: { consentType: p.summary?.consentType } });
  await audit({ walletId: wallet.id, actor: actor.email, action: 'proof.revoked', target: id });
}
