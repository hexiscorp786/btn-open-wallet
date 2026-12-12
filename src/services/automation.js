import crypto from 'node:crypto';
import { db } from '../db.js';
import { uuid, bad, notFound, forbidden, randomToken, sha256b64u } from '../lib/util.js';
import { encrypt, decrypt } from '../lib/crypto.js';
import { typeForVct } from '../lib/vct.js';
import { typeFromDoctype } from '../lib/mdoc.js';
import { readOffer, wellKnown, receiveFromOffer, addNotification } from './vault.js';
import { createConsent, normaliseTerms } from './consent.js';
import { getType } from './credentialTypes.js';
import { audit } from './audit.js';
import { emit } from './btnEvents.js';

// ----------------------------------------------------------------------------
// Business-wallet automation (from WE BUILD: "credential offer endpoint" and "EAA exchange automation")
//
// 1. A wallet has a public CREDENTIAL OFFER ENDPOINT (in its DID document). Another business's issuer system can
//    push an OpenID4VCI offer there, machine to machine. An optional shared secret keeps spam out.
// 2. The owner can set RULES so routine exchanges need no click:
//      receive: "accept <type> from <issuer> automatically"           (offer_rules)
//      share:   "share <type> (these details) with <business>"         (a standing permission, channel 'automation_rule')
//    Everything else waits in the inbox for a person. Every automatic action is logged and signed as usual.
// ----------------------------------------------------------------------------

const confType = (id, c) => (c?.vct ? typeForVct(c.vct) : c?.doctype ? typeFromDoctype(c.doctype) : (c?.credential_definition?.type || []).filter((t) => t !== 'VerifiableCredential').pop() || String(id).split('.')[0]);

// ---------------------------------------------------------------- endpoint settings
export async function endpointSettings(walletId) {
  const r = await db.one('select * from wallet_endpoints where wallet_id=$1', [walletId]);
  return { acceptOffers: r ? r.accept_offers : true, secretSet: !!r?.offer_secret_hash };
}
export async function setEndpointSettings(wallet, actor, { acceptOffers, newSecret = false, clearSecret = false } = {}) {
  const cur = await db.one('select * from wallet_endpoints where wallet_id=$1', [wallet.id]);
  const secret = newSecret ? `btnoff_${randomToken(24)}` : null;
  const hash = secret ? sha256b64u(secret) : clearSecret ? null : cur?.offer_secret_hash || null;
  const accept = acceptOffers === undefined ? (cur ? cur.accept_offers : true) : !!acceptOffers;
  await db.query(`insert into wallet_endpoints(wallet_id, accept_offers, offer_secret_hash) values($1,$2,$3)
    on conflict (wallet_id) do update set accept_offers=excluded.accept_offers, offer_secret_hash=excluded.offer_secret_hash, updated_at=now()`, [wallet.id, accept, hash]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'endpoint.settings', detail: { acceptOffers: accept, secret: secret ? 'new' : clearSecret ? 'cleared' : 'unchanged' } });
  return { acceptOffers: accept, secretSet: !!hash, ...(secret ? { secret } : {}) };
}

// ---------------------------------------------------------------- receive rules
export async function listRules(walletId) {
  const receive = await db.query('select id, issuer, credential_type, uses, active, expires_at, created_at from offer_rules where wallet_id=$1 order by created_at desc', [walletId]);
  const share = await db.query("select id, verifier_id, verifier_name, scope, purpose_code, use_count, max_uses, status, expires_at, created_at from consents where wallet_id=$1 and channel='automation_rule' and parent_id is null order by created_at desc", [walletId]);
  return {
    receive: receive.map((r) => ({ id: r.id, issuer: r.issuer, type: r.credential_type, uses: r.uses, active: r.active && (!r.expires_at || new Date(r.expires_at) > new Date()), expiresAt: r.expires_at, createdAt: r.created_at })),
    share: share.map((c) => ({ id: c.id, business: c.verifier_id, businessName: c.verifier_name, credentials: c.scope?.credentials || [], purposeCode: c.purpose_code, uses: c.use_count, maxUses: c.max_uses,
      active: c.status === 'granted' && (!c.expires_at || new Date(c.expires_at) > new Date()), status: c.status, expiresAt: c.expires_at, createdAt: c.created_at })),
  };
}
export async function addReceiveRule(wallet, actor, { issuer, type, validDays } = {}) {
  const iss = String(issuer || '').trim();
  if (!/^(https:\/\/|http:\/\/localhost|http:\/\/127\.0\.0\.1|did:)/.test(iss) || iss.length > 300) throw bad('Give the issuer as its https address or its DID', 'bad_issuer');
  const t = await getType(type);
  if (!t) throw bad(`Unknown credential type: ${type}`, 'unknown_type');
  const days = Math.min(Math.max(Number(validDays) || 365, 1), 3 * 365);
  const id = uuid();
  await db.query(`insert into offer_rules(id, wallet_id, issuer, credential_type, created_by, expires_at) values($1,$2,$3,$4,$5,$6)
    on conflict (wallet_id, issuer, credential_type) do update set active=true, expires_at=excluded.expires_at, created_by=excluded.created_by`, [id, wallet.id, iss.replace(/\/+$/, ''), type, actor.id, new Date(Date.now() + days * 86400000)]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'rule.receive_added', target: iss, detail: { type, days } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'AUTOMATION_RULE_SET', subjectRef: wallet.did, data: { direction: 'receive', credentialType: type, counterparty: iss } });
  return (await listRules(wallet.id)).receive.find((r) => r.issuer === iss.replace(/\/+$/, '') && r.type === type);
}
export async function removeRule(wallet, actor, id) {
  const r = await db.one('update offer_rules set active=false where id=$1 and wallet_id=$2 returning id', [id, wallet.id]);
  if (r) { await audit({ walletId: wallet.id, actor: actor.email, action: 'rule.receive_removed', target: id }); return { ok: true }; }
  const c = await db.one("update consents set status='revoked', revoked_at=now() where id=$1 and wallet_id=$2 and channel='automation_rule' and status='granted' returning id", [id, wallet.id]);
  if (!c) throw notFound('Rule not found');
  await audit({ walletId: wallet.id, actor: actor.email, action: 'rule.share_removed', target: id });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CONSENT_REVOKED', subjectRef: wallet.did, consentRef: id, data: { channel: 'automation_rule' } });
  return { ok: true };
}

// Share rule = a standing permission given in advance. It is a signed consent receipt like any other, so the
// other business can rely on it and the owner can see and withdraw it under "Permissions given".
export async function addShareRule(wallet, actor, member, { business, businessName, credentials, purposeCode, validDays, maxUses } = {}) {
  const did = String(business || '').trim();
  if (!did.startsWith('did:') || did.length > 300) throw bad('Give the other business as its DID (its wallet or verifier DID)', 'bad_business');
  if (!Array.isArray(credentials) || !credentials.length || credentials.length > 10) throw bad('Choose 1 to 10 credential types', 'bad_scope');
  const scope = [];
  for (const c of credentials) {
    const t = await getType(c.type);
    if (!t) throw bad(`Unknown credential type: ${c.type}`, 'unknown_type');
    const allowed = Object.keys(t.subject_schema?.properties || {});
    const claims = [...new Set([].concat(c.claims || []).map(String))].filter((n) => allowed.includes(n));
    if (!claims.length) throw bad(`Choose at least one detail of ${t.display_name}`, 'bad_scope');
    scope.push({ type: c.type, claims });
  }
  const days = Math.min(Math.max(Number(validDays) || 90, 1), 365);
  const terms = normaliseTerms({ type: 'standing', validUntil: new Date(Date.now() + days * 86400000), maxUses: maxUses ? Number(maxUses) : 100, purposeCode: purposeCode || null, retentionDays: 30 });
  if (!purposeCode) terms.purposeCode = null; // any purpose, unless the owner limits it
  const out = await createConsent({ wallet, member, actorUser: actor, verifier: { did, name: String(businessName || did).slice(0, 120) }, purpose: 'Automatic sharing rule set by the owner',
    terms, credentials: [], channel: 'automation_rule', scope: { credentials: scope } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'AUTOMATION_RULE_SET', subjectRef: wallet.did, consentRef: out.id, data: { direction: 'share', credentialTypes: scope.map((s) => s.type), counterparty: did } });
  return { id: out.id, receiptHash: out.receiptHash };
}

// ---------------------------------------------------------------- the public credential offer endpoint
async function ownerOf(walletId) {
  return db.one("select m.*, u.email, u.id as uid from wallet_members m join users u on u.id=m.user_id where m.wallet_id=$1 and m.role='owner' order by m.created_at limit 1", [walletId]);
}
export async function receivePushedOffer(walletId, body = {}, headers = {}) {
  const wallet = await db.one('select * from wallets where id=$1', [walletId]);
  if (!wallet) throw notFound('Wallet not found');
  const settings = await db.one('select * from wallet_endpoints where wallet_id=$1', [walletId]);
  if (settings && !settings.accept_offers) throw forbidden('This wallet does not accept pushed offers');
  if (settings?.offer_secret_hash) {
    const given = String(headers.authorization || '').replace(/^Bearer\s+/i, '');
    const a = Buffer.from(sha256b64u(given)); const b = Buffer.from(settings.offer_secret_hash);
    if (!given || a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw forbidden('This wallet needs its offer secret (Authorization: Bearer ...)');
  }
  const input = body.credential_offer ? JSON.stringify(typeof body.credential_offer === 'string' ? JSON.parse(body.credential_offer) : body.credential_offer)
    : body.credential_offer_uri ? `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(body.credential_offer_uri)}` : null;
  if (!input) throw bad('Send credential_offer or credential_offer_uri', 'invalid_request');
  const pending = await db.one("select count(*)::int as n from offer_inbox where wallet_id=$1 and status='pending'", [walletId]);
  if (pending.n >= 100) throw bad('Offer inbox is full', 'inbox_full');
  const offer = await readOffer(input);
  const meta = await wellKnown(offer.credential_issuer, 'openid-credential-issuer');
  if (meta.credential_issuer !== offer.credential_issuer) throw bad('Issuer metadata does not match the offer', 'bad_offer');
  const types = (offer.credential_configuration_ids || []).map((id) => confType(id, meta.credential_configurations_supported?.[id]));
  const id = uuid();
  const issuerName = meta.display?.[0]?.name || offer.credential_issuer;
  const sender = String(body.sender || '').slice(0, 200) || null;
  await db.query('insert into offer_inbox(id,wallet_id,credential_issuer,issuer_did,issuer_name,types,offer_enc,sender) values($1,$2,$3,$4,$5,$6::jsonb,$7,$8)',
    [id, walletId, offer.credential_issuer, meta.issuer_did || null, issuerName, JSON.stringify(types), encrypt(JSON.stringify(offer)), sender]);
  await audit({ walletId, actor: sender || offer.credential_issuer, action: 'offer.pushed', target: id, detail: { issuer: offer.credential_issuer, types } });

  // an owner rule covers it? (the issuer by address or DID, every offered type)
  const issuers = [offer.credential_issuer.replace(/\/+$/, ''), meta.issuer_did].filter(Boolean);
  const rules = await db.query('select * from offer_rules where wallet_id=$1 and active and (expires_at is null or expires_at > now()) and issuer = any($2::text[])', [walletId, issuers]);
  const covered = types.length && types.every((t) => rules.some((r) => r.credential_type === t));
  const tx = offer.grants?.['urn:ietf:params:oauth:grant-type:pre-authorized_code']?.tx_code;
  if (covered && !tx) {
    const owner = await ownerOf(walletId);
    try {
      const stored = await receiveFromOffer(wallet, { id: owner.uid, email: `${owner.email} (automatic rule)` }, owner, input, {});
      const credId = stored?.id || stored?.credential?.id || null;
      await db.query("update offer_inbox set status='accepted_auto', credential_id=$2, closed_at=now() where id=$1", [id, credId]);
      for (const r of rules.filter((x) => types.includes(x.credential_type))) await db.query('update offer_rules set uses=uses+1 where id=$1', [r.id]);
      await addNotification(walletId, credId, 'received', `${issuerName} sent ${types.join(', ')}. Accepted automatically under your rule.`);
      await emit({ actorDid: wallet.did, walletId, type: 'OFFER_AUTO_ACCEPTED', subjectRef: wallet.did, data: { issuer: offer.credential_issuer, credentialTypes: types } });
      return { offer_id: id, status: 'accepted_auto' };
    } catch (e) {
      await db.query("update offer_inbox set note=$2 where id=$1", [id, `Automatic rule could not be used: ${e.message}`]);
    }
  }
  await addNotification(walletId, null, 'request', `${issuerName} wants to send you ${types.join(', ') || 'a credential'}. Open "Offers received" to accept or decline.`);
  return { offer_id: id, status: 'pending' };
}

export async function listOfferInbox(walletId) {
  await db.query("update offer_inbox set status='expired', closed_at=now() where wallet_id=$1 and status='pending' and received_at < now() - interval '30 days'", [walletId]);
  return (await db.query('select id, credential_issuer, issuer_did, issuer_name, types, sender, status, credential_id, note, received_at, closed_at from offer_inbox where wallet_id=$1 order by received_at desc limit 100', [walletId]));
}
export async function acceptPushedOffer(wallet, actor, member, id, opts = {}) {
  const r = await db.one("select * from offer_inbox where id=$1 and wallet_id=$2", [id, wallet.id]);
  if (!r) throw notFound('Offer not found');
  if (r.status !== 'pending') throw bad('This offer was already handled', 'already_handled');
  const offer = decrypt(r.offer_enc);
  const stored = await receiveFromOffer(wallet, actor, member, offer, opts);
  const credId = stored?.id || stored?.credential?.id || null;
  await db.query("update offer_inbox set status='accepted', credential_id=$2, closed_at=now() where id=$1", [id, credId]);
  return { ...stored, offerId: id };
}
export async function declinePushedOffer(wallet, actor, id) {
  const r = await db.one("update offer_inbox set status='declined', closed_at=now() where id=$1 and wallet_id=$2 and status='pending' returning id", [id, wallet.id]);
  if (!r) throw notFound('Offer not found or already handled');
  await audit({ walletId: wallet.id, actor: actor.email, action: 'offer.declined', target: id });
  return { ok: true };
}
