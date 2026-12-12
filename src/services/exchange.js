import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, notFound, forbidden, randomToken, nowSec } from '../lib/util.js';
import { encrypt, decrypt } from '../lib/crypto.js';
import { getSigner } from '../lib/keystore.js';
import { didWebToUrl } from '../lib/did.js';
import { request as httpRequest, getJson } from '../lib/safefetch.js';
import { verifyCredential } from './verify.js';
import { getType } from './credentialTypes.js';
import { addNotification } from './vault.js';
import { audit } from './audit.js';
import { emit } from './btnEvents.js';
import { identityVerifierInfo } from './identification.js';

// ----------------------------------------------------------------------------
// WALLET-TO-WALLET EXCHANGE
//
// 1. ASK another wallet for credentials (a presentation, with that wallet's consent).
//    This wallet plays the verifier: it signs an OpenID4VP-style request with its own DID, and accepts the
//    answer at a public response address. Any wallet that speaks the same protocol can answer.
//    Sending is the existing "share" flow: open the other wallet's request link and approve.
// 2. MOVE a credential to another wallet. A credential is bound to the holder's key, so it cannot simply be
//    copied. Instead the holder asks the ISSUER to re-issue it to the new wallet (the issuer decides).
//    The issuer answers with a normal OpenID4VCI offer that ANY OpenID4VCI wallet can collect.
// ----------------------------------------------------------------------------
const walletBase = (wid) => `${config.origin}/wallets/${wid}/exchange`;

// ---------------------------------------------------------------- 1. asking
export async function createPeerRequest(wallet, actor, { purpose, query, retentionDays, expiresMinutes } = {}) {
  if (!purpose?.trim()) throw bad('Say why you are asking (the other person sees this)', 'no_purpose');
  const creds = query?.credentials;
  if (!Array.isArray(creds) || !creds.length || creds.length > 10) throw bad('Choose between 1 and 10 credentials to ask for', 'bad_query');
  const seen = new Set();
  const clean = [];
  for (const c of creds) {
    if (!c?.id || !/^[A-Za-z0-9_-]{1,40}$/.test(c.id) || seen.has(c.id)) throw bad('Each requested item needs a short unique id', 'bad_query');
    seen.add(c.id);
    const type = await getType(c.type);
    if (!type) throw bad(`Unknown credential type: ${c.type}`, 'unknown_type');
    const claims = (c.claims || []).map((x) => ({ name: String(x.name), ...(x.required === false ? { required: false } : {}) }));
    if (!claims.length) throw bad(`Choose at least one detail to ask for in ${type.display_name}`, 'bad_query');
    clean.push({ id: c.id, type: c.type, ...(c.required === false ? { required: false } : {}), claims });
  }
  const retention = Math.min(Math.max(Number(retentionDays) || 30, 1), 365);
  const expires = new Date(Date.now() + Math.min(Math.max(Number(expiresMinutes) || 60, 5), 7 * 24 * 60) * 60000);
  const id = uuid();
  await db.query(
    'insert into peer_requests(id,wallet_id,created_by,purpose,nonce,state,query,retention_days,expires_at) values($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)',
    [id, wallet.id, actor.id, purpose.trim().slice(0, 300), randomToken(16), randomToken(16), j({ credentials: clean }), retention, expires]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'exchange.requested', target: id, detail: { purpose, types: clean.map((c) => c.type) } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'PEER_REQUEST_CREATED', subjectRef: wallet.did, data: { credentialTypes: clean.map((c) => c.type) } });
  const requestUri = `${walletBase(wallet.id)}/requests/${id}/object`;
  return {
    id, requestUri, expiresAt: expires.toISOString(),
    walletLink: `${config.origin}/#/present?request_uri=${encodeURIComponent(requestUri)}`,
    deepLink: `openid4vp://authorize?client_id=${encodeURIComponent(wallet.did)}&request_uri=${encodeURIComponent(requestUri)}`,
  };
}

// Public: the signed request object another wallet fetches.
export async function peerRequestObject(walletId, id) {
  const r = await db.one("select * from peer_requests where id=$1 and wallet_id=$2 and status='pending'", [id, walletId]);
  if (!r || new Date(r.expires_at) < new Date()) return null;
  const w = await db.one('select * from wallets where id=$1', [walletId]);
  const signer = await getSigner(`${w.did}#key-1`);
  // mutual identification: the asking wallet presents its own IEC DIA / EBWOID, bound to this request
  const verifierInfo = await identityVerifierInfo(w, { aud: w.did, nonce: r.nonce }).catch(() => []);
  return signer.signJwt({ typ: 'oauth-authz-req+jwt' }, {
    iss: w.did, client_id: w.did, client_name: w.name, nonce: r.nonce, state: r.state, response_mode: 'direct_post',
    response_uri: `${walletBase(w.id)}/response/${r.id}`, purpose: r.purpose, iat: nowSec(), exp: Math.floor(new Date(r.expires_at).getTime() / 1000),
    dcql_query: r.query, retention_days: r.retention_days, ...(verifierInfo.length ? { verifier_info: verifierInfo } : {}),
  });
}

// Public: another wallet delivers its presentation here.
export async function receivePeerResponse(walletId, id, body) {
  const r = await db.one('select * from peer_requests where id=$1 and wallet_id=$2', [id, walletId]);
  if (!r) throw notFound('Request not found');
  if (r.status !== 'pending') throw bad('This request has already been answered or closed', 'already_answered');
  if (new Date(r.expires_at) < new Date()) { await db.query("update peer_requests set status='cancelled' where id=$1", [id]); throw bad('This request has expired', 'expired'); }
  if (body.state !== r.state) throw bad('State does not match', 'bad_state');
  const w = await db.one('select * from wallets where id=$1', [walletId]);
  let vp = body.vp_token || {};
  if (typeof vp === 'string') { try { vp = JSON.parse(vp); } catch { throw bad('vp_token is not valid JSON', 'invalid_request'); } }

  // claim the request first so a second answer cannot race this one
  const claimed = await db.one("update peer_requests set status='received', answered_at=now() where id=$1 and status='pending' returning id", [id]);
  if (!claimed) throw bad('This request has already been answered or closed', 'already_answered');

  const credentials = {};
  for (const cq of r.query.credentials) {
    const tok = [].concat(vp[cq.id] || [])[0];
    const required = cq.required !== false;
    if (!tok) { credentials[cq.id] = { type: cq.type, presented: false, required, ok: !required, checks: [] }; continue; }
    const res = await verifyCredential(tok, { expectKb: { aud: w.did, nonce: r.nonce }, partial: true, strictStatus: true });
    if (res.type !== cq.type) res.checks.push({ id: 'type', label: 'Is the credential type that was asked for', ok: false, detail: `Asked for ${cq.type}, received ${res.type}` });
    for (const c of cq.claims || []) {
      if (c.required !== false && !(res.subject && c.name in res.subject)) res.checks.push({ id: `claim_${c.name}`, label: `Detail "${c.name}" shared`, ok: false, detail: 'A required detail was not shared' });
    }
    const ok = res.checks.every((c) => c.ok || c.warn);
    credentials[cq.id] = {
      type: cq.type, presented: true, required, ok, status: ok ? res.status : (res.status === 'valid' ? 'invalid' : res.status), issuer: res.issuer, issuerName: res.trust?.name || null,
      jti: res.jti, boundTo: res.holderDid, checks: res.checks, shared: res.subject || {}, validUntil: res.validUntil,
    };
  }
  const missing = Object.values(credentials).filter((c) => c.required && !c.presented).map((c) => c.type);
  const accepted = missing.length === 0 && Object.values(credentials).every((c) => !c.presented || c.ok);
  const result = { accepted, credentials, missingRequired: missing, fromWallet: body.wallet_did || null, receivedAt: new Date().toISOString() };
  await db.query('update peer_requests set status=$2, result_enc=$3, responder_did=$4 where id=$1', [id, accepted ? 'received' : 'rejected', encrypt(JSON.stringify(result)), body.wallet_did || null]);
  await addNotification(walletId, null, 'exchange', accepted
    ? `Received verified credentials for "${r.purpose}"`
    : `A reply to "${r.purpose}" arrived but did not pass verification. Open it to see why.`);
  await audit({ walletId, actor: body.wallet_did || 'another wallet', action: 'exchange.received', target: id, detail: { accepted } });
  await emit({ actorDid: w.did, walletId, type: 'PEER_PRESENTATION_RECEIVED', subjectRef: body.wallet_did || null, data: { accepted, credentialTypes: r.query.credentials.map((c) => c.type) } });
  return { accepted, request_id: id };
}

export async function purgeExpiredReceived() {
  await db.query(
    "update peer_requests set status='deleted', result_enc=null where status in ('received','rejected') and result_enc is not null and answered_at + (retention_days * interval '1 day') < now()");
}

const shape = (r, withResult) => {
  const expired = r.status === 'pending' && new Date(r.expires_at) < new Date();
  const out = {
    id: r.id, purpose: r.purpose, status: expired ? 'expired' : r.status, createdAt: r.created_at, expiresAt: r.expires_at, answeredAt: r.answered_at,
    retentionDays: r.retention_days, types: (r.query.credentials || []).map((c) => c.type), fromWallet: r.responder_did,
  };
  if (withResult) {
    out.query = r.query;
    out.result = r.result_enc ? JSON.parse(decrypt(r.result_enc)) : null;
    if (r.status === 'pending' && !expired) out.requestUri = `${walletBase(r.wallet_id)}/requests/${r.id}/object`;
  }
  return out;
};
export async function listPeerRequests(walletId) {
  await purgeExpiredReceived();
  return (await db.query('select * from peer_requests where wallet_id=$1 and status<>$2 order by created_at desc limit 100', [walletId, 'deleted'])).map((r) => shape(r, false));
}
export async function getPeerRequest(walletId, id) {
  const r = await db.one('select * from peer_requests where id=$1 and wallet_id=$2', [id, walletId]);
  if (!r) throw notFound('Request not found');
  const o = shape(r, true);
  if (o.status === 'pending') {
    o.requestUri = `${walletBase(walletId)}/requests/${id}/object`;
    o.walletLink = `${config.origin}/#/present?request_uri=${encodeURIComponent(o.requestUri)}`;
  }
  return o;
}
export async function closePeerRequest(wallet, actor, id) {
  const r = await db.one('select * from peer_requests where id=$1 and wallet_id=$2', [id, wallet.id]);
  if (!r) throw notFound('Request not found');
  if (r.status === 'pending') await db.query("update peer_requests set status='cancelled' where id=$1", [id]);
  else await db.query("update peer_requests set status='deleted', result_enc=null where id=$1", [id]); // received details are removed on request
  await audit({ walletId: wallet.id, actor: actor.email, action: r.status === 'pending' ? 'exchange.cancelled' : 'exchange.deleted', target: id });
}

// ---------------------------------------------------------------- 2. moving a credential
const issuerBaseFromDid = (did) => didWebToUrl(did).replace(/\/\.well-known\/did\.json$/, '').replace(/\/did\.json$/, '');

export async function moveCredential(wallet, actor, member, credentialId, { newHolder } = {}) {
  const row = await db.one('select * from credentials where id=$1 and wallet_id=$2', [credentialId, wallet.id]);
  if (!row) throw notFound('Credential not found');
  if (member.role !== 'owner' && row.holder_member_id !== member.user_id) throw forbidden('Only the owner, or the person a credential was issued to, can move it');
  if (row.status !== 'valid' || !row.is_current) throw bad(`This credential is ${row.is_current ? row.status : 'not the current version'} and cannot be moved`, 'not_movable');
  if (newHolder && !/^did:web:/.test(newHolder)) throw bad('The receiving wallet identifier must be a did:web identifier. Leave it empty to let the receiving wallet choose.', 'bad_new_holder');

  const base = issuerBaseFromDid(row.issuer_did);
  let meta;
  try { meta = await getJson(`${base}/.well-known/openid-credential-issuer`); }
  catch (e) { throw bad(`The issuer's details could not be read (${e.message})`, 'issuer_unreachable'); }
  const endpoint = meta.reissue_endpoint;
  const issuerHost = decodeURIComponent(row.issuer_did.split(':')[2] || '');
  if (!endpoint) throw bad('This issuer does not offer moving credentials to another wallet. Ask the issuer to issue it again to the new wallet.', 'not_supported');
  if (new URL(endpoint).host !== issuerHost) throw bad('The issuer\'s move address does not belong to the issuer', 'bad_endpoint');

  const signer = await getSigner(row.holder_did_url);
  const holderDid = row.holder_did_url.split('#')[0];
  const jwt = signer.signJwt({ typ: 'el-move-request+jwt' }, {
    iss: holderDid, aud: meta.credential_issuer || base, jti: row.jti, ...(newHolder ? { new_holder: newHolder } : {}),
    nonce: randomToken(16), iat: nowSec(), exp: nowSec() + 300,
  });
  const r = await httpRequest(endpoint, { method: 'POST', body: { move_request: jwt } });
  if (r.status !== 200 || !r.json?.offer_uri) throw bad(`The issuer did not agree to move this credential: ${r.json?.error_description || r.json?.error || r.status}`, 'move_refused');

  await addNotification(wallet.id, row.id, 'move', `Move started for ${row.type}. Give the link to the receiving wallet. This credential will be revoked by the issuer once the new wallet collects it.`);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'credential.move_requested', target: row.id, detail: { jti: row.jti, newHolder: newHolder || null } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'CREDENTIAL_MOVE_REQUESTED', subjectRef: wallet.did, credentialRef: row.jti, data: { credentialType: row.type, newHolderNamed: !!newHolder } });
  return { offerUri: r.json.offer_uri, deepLink: r.json.deep_link, expiresAt: r.json.expires_at, newHolder: newHolder || null };
}
