import { db, j } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, notFound, forbidden, nowSec, randomToken, HttpError } from '../lib/util.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { resolveKey } from '../lib/did.js';
import { getSigner } from '../lib/keystore.js';
import { SCHEMES, normaliseId, walletIdentifiers } from './webuild.js';
import { audit } from './audit.js';
import { emit } from './btnEvents.js';

// ----------------------------------------------------------------------------
// BTN DIGITAL DIRECTORY (from WE BUILD: identification, discovery, connection; endpoint lookup service)
//
// "I know this business's IEC (or GSTIN, LEI, EUID ...). Where is its wallet?"
// - A wallet may list an identifier ONLY if it holds a valid credential proving it (IEC DIA for an IEC, EBWOID for
//   an EUID ...). The proof is re-checked on every lookup, so a revoked IEC drops out of the directory by itself.
// - Lookups are exact-match only. There is no list or search, so the directory cannot be scraped.
// - "partners" entries answer only to callers who prove who they are (a short JWT signed by their DID) and are on
//   the owner's allow list. Unknown, hidden and not-allowed all get the same "not found" answer.
// ----------------------------------------------------------------------------
const AUD = () => `${config.origin}/directory`;
const seenJti = new Map();
const hits = new Map();

function rateLimit(key, max = 30) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < 60000);
  list.push(now);
  hits.set(key, list);
  if (hits.size > 5000) for (const [k, v] of hits) if (!v.some((t) => now - t < 60000)) hits.delete(k);
  if (list.length > max) throw new HttpError(429, 'Too many directory lookups; try again in a minute', 'rate_limited');
}

const endpointsFor = (w) => ({
  did: w.did, didDocument: `${config.origin}/wallets/${w.id}/did.json`,
  credentialOffer: `${config.origin}/wallets/${w.id}/credential_offer`, presentationInbox: `${config.origin}/wallets/${w.id}/inbox`,
  delivery: `${config.origin}/wallets/${w.id}/deliveries`,
});

export function directoryMetadata() {
  return { directory: AUD(), lookup_endpoint: `${config.origin}/directory/lookup`, schemes: Object.fromEntries(Object.entries(SCHEMES).map(([k, s]) => [k, { name: s.name, iso6523_icd: s.icd }])),
    requester_proof: { typ: 'btn-directory-lookup+jwt', aud: AUD(), max_age_seconds: 300, claims: ['iss (your DID)', 'aud', 'iat', 'jti'] },
    rate_limit_per_minute: 30, enumeration: 'not possible: exact-match lookups only, one answer for unknown and not-allowed' };
}

// ---------------------------------------------------------------- managing entries (wallet owner)
export async function listEntries(walletId) {
  const rows = await db.query('select * from directory_entries where wallet_id=$1 order by created_at', [walletId]);
  const proven = await walletIdentifiers(walletId);
  return rows.map((r) => ({ id: r.id, scheme: r.scheme, identifier: r.identifier, visibility: r.visibility, allow: r.allow, proofType: r.proof_type,
    stillProven: proven[r.scheme]?.value === r.identifier, createdAt: r.created_at }));
}
export async function provableIdentifiers(walletId) {
  const p = await walletIdentifiers(walletId);
  return Object.entries(p).filter(([k]) => SCHEMES[k]).map(([scheme, v]) => ({ scheme, identifier: v.value, proofType: v.type, name: SCHEMES[scheme].name }));
}
export async function publish(wallet, actor, { scheme, identifier, visibility = 'partners', allow = [] } = {}) {
  const n = normaliseId(scheme, identifier);
  const proven = (await walletIdentifiers(wallet.id))[n.scheme];
  if (!proven || proven.value !== n.identifier) {
    const need = SCHEMES[n.scheme].proof.map(([t]) => t).join(' or ') || 'a credential that carries it';
    throw bad(`This wallet must hold a valid ${need} with ${n.scheme} ${n.identifier} before it can list it`, 'not_proven');
  }
  if (!['public', 'partners'].includes(visibility)) throw bad('visibility must be public or partners', 'bad_visibility');
  const allowList = [...new Set([].concat(allow || []).map((d) => String(d).trim()).filter((d) => d.startsWith('did:') && d.length < 300))].slice(0, 200);
  const other = await db.one('select * from directory_entries where scheme=$1 and identifier=$2', [n.scheme, n.identifier]);
  if (other && other.wallet_id !== wallet.id) {
    // the other wallet keeps it only while it still proves it
    const stillThere = (await walletIdentifiers(other.wallet_id))[n.scheme]?.value === n.identifier;
    if (stillThere) throw new HttpError(409, `${n.scheme} ${n.identifier} is already listed by another wallet that proves it. Contact the platform operator.`, 'already_listed');
    await db.query('delete from directory_entries where id=$1', [other.id]);
  }
  await db.query(`insert into directory_entries(id, wallet_id, scheme, identifier, visibility, allow, proof_credential_id, proof_type) values($1,$2,$3,$4,$5,$6::jsonb,$7,$8)
    on conflict (scheme, identifier) do update set visibility=excluded.visibility, allow=excluded.allow, proof_credential_id=excluded.proof_credential_id, proof_type=excluded.proof_type`,
  [uuid(), wallet.id, n.scheme, n.identifier, visibility, j(allowList), proven.credentialId, proven.type]);
  await audit({ walletId: wallet.id, actor: actor.email, action: 'directory.published', target: `${n.scheme}:${n.identifier}`, detail: { visibility, allow: allowList.length } });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'DIRECTORY_ENTRY_PUBLISHED', subjectRef: wallet.did, data: { scheme: n.scheme, visibility } });
  return (await listEntries(wallet.id)).find((e) => e.scheme === n.scheme);
}
export async function removeEntry(wallet, actor, id) {
  const r = await db.one('delete from directory_entries where id=$1 and wallet_id=$2 returning scheme', [id, wallet.id]);
  if (!r) throw notFound('Entry not found');
  await audit({ walletId: wallet.id, actor: actor.email, action: 'directory.removed', target: id });
  await emit({ actorDid: wallet.did, walletId: wallet.id, type: 'DIRECTORY_ENTRY_REMOVED', subjectRef: wallet.did, data: { scheme: r.scheme } });
  return { ok: true };
}

// ---------------------------------------------------------------- lookups
async function requesterFrom(token) {
  if (!token) return null;
  let p;
  try { p = parseJwt(token); } catch { throw forbidden('requester proof is not a JWT'); }
  const { header, payload } = p;
  if (header.typ !== 'btn-directory-lookup+jwt') throw forbidden('requester proof must have typ btn-directory-lookup+jwt');
  if (payload.aud !== AUD()) throw forbidden(`requester proof aud must be ${AUD()}`);
  if (!payload.iat || Math.abs(nowSec() - payload.iat) > 300) throw forbidden('requester proof is too old');
  if (!payload.jti || seenJti.has(payload.jti)) throw forbidden('requester proof was already used');
  if (!header.kid?.startsWith(`${payload.iss}#`)) throw forbidden('requester proof kid must belong to iss');
  const { publicJwk } = await resolveKey(header.kid);
  if (!verifyJwtSignature(p, publicJwk)) throw forbidden('requester proof signature is invalid');
  seenJti.set(payload.jti, Date.now());
  if (seenJti.size > 10000) for (const [k, t] of seenJti) if (Date.now() - t > 600000) seenJti.delete(k);
  return payload.iss.split(':users:')[0];
}

export async function lookup({ scheme, identifier, requester_proof: proof } = {}, { ip = '' } = {}) {
  const requester = await requesterFrom(proof);
  rateLimit(requester || `ip:${ip}`);
  const nf = notFound('No wallet is listed for that identifier, or you are not allowed to see it');
  let n;
  try { n = normaliseId(scheme, identifier); } catch (e) { throw e; }
  const e = await db.one('select d.*, w.did, w.id as wid, w.name as wname from directory_entries d join wallets w on w.id=d.wallet_id where d.scheme=$1 and d.identifier=$2', [n.scheme, n.identifier]);
  const allowed = e && (e.visibility === 'public' || (requester && (e.allow || []).includes(requester)) || requester === e.did);
  // the proof must still hold right now
  const proven = allowed ? (await walletIdentifiers(e.wallet_id))[n.scheme]?.value === n.identifier : false;
  await db.query('insert into directory_lookups(id, entry_id, requester, ok) values($1,$2,$3,$4)', [uuid(), e?.id || null, requester || `ip:${ip}`, !!(allowed && proven)]);
  if (!allowed || !proven) throw nf;
  return { scheme: n.scheme, identifier: n.identifier, name: e.wname, wallet: endpointsFor({ id: e.wid, did: e.did }), proof: { credentialType: e.proof_type, checkedAt: new Date().toISOString() } };
}

// The wallet's own signed lookup proof, so the wallet screen (and peer wallets) use the same checked path.
export async function requesterProof(wallet) {
  const signer = await getSigner(`${wallet.did}#key-1`);
  return signer.signJwt({ typ: 'btn-directory-lookup+jwt' }, { iss: wallet.did, aud: AUD(), iat: nowSec(), jti: randomToken(12) });
}
