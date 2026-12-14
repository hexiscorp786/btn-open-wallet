import { db, j } from '../db.js';
import { config } from '../config.js';
import { createKey, getSigner, didDocument, fullDidDocument } from '../lib/keystore.js';
import { resolveKey } from '../lib/did.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { companion, verifyCompanion, pqSignDetached, pqVerifyDetached } from '../lib/pq.js';
import { canonicalize } from '../lib/jose.js';
import { bad, notFound, nowSec, sha256b64u } from '../lib/util.js';
import { EVENT_INDEX } from './btnEventTypes.js';

// ----------------------------------------------------------------------------
// REFERENCE BTN REGISTRY (Event Registry + Consent Registry + document state).
//
// Stands in for the shared BTN registry so the whole flow can be run and tested.
// Any wallet, issuer or financier posts signed events here. The registry:
//   - verifies the signature against the actor's DID,
//   - checks the actor's role may emit that event type,
//   - tags the source (Authoritative / Verified / Asserted),
//   - appends it to one hash chain (tamper-evident),
//   - updates the Consent Registry and document state (financing lock),
//   - returns a receipt signed by the registry's own DID.
// It stores pointers and hashes only. A production registry would add access control
// for queries, a keyed hash for document keys, and the BTN Authority Registry for roles.
// ----------------------------------------------------------------------------

export const registryDid = () => `${config.didBase}:btn-registry`;

export async function ensureRegistryKey() {
  if (!config.enableBtnRegistry) return;
  const did = registryDid();
  if (!(await db.one('select 1 as x from keys where did_url=$1', [`${did}#key-1`]))) await createKey('registry', 'btn-registry', did);
}
export async function registryDidDoc() {
  const doc = await fullDidDocument(registryDid());
  if (!doc) return null;
  return { ...doc, service: [{ id: '#events', type: 'BTNEventRegistry', serviceEndpoint: `${config.origin}/btn-registry/events` }] };
}

// Who is this actor? Production: the BTN Authority Registry. Here: trust registry, local verifiers, wallet DIDs.
async function actorRole(did) {
  if (await db.one("select 1 as x from trust_registry where issuer_did=$1 and status='active' limit 1", [did])) return 'issuer';
  if (await db.one('select 1 as x from verifiers where did=$1', [did])) return 'verifier';
  if (/:wallets:[^:]+$/.test(did)) return 'wallet';
  if (await db.one('select 1 as x from issuers where did=$1', [did])) return 'issuer_unlisted';
  return 'unknown';
}
const SOURCE = { issuer: 'Authoritative', verifier: 'Verified', wallet: 'Asserted', issuer_unlisted: 'Asserted', unknown: 'Asserted' };

export async function ingest(body) {
  const jws = String(body?.event || '');
  let ev;
  try { ev = parseJwt(jws); } catch { throw bad('event is not a signed JWT', 'invalid_event'); }
  const { header, payload } = ev;
  const btn = payload.btn;
  if (header.typ !== 'btn-event+jwt' || !header.kid || !btn) throw bad('Wrong event type or missing key id', 'invalid_event');
  if (header.kid.split('#')[0] !== payload.iss || btn.actor !== payload.iss) throw bad('Event must be signed by its actor', 'invalid_event');
  const def = EVENT_INDEX[btn.eventType];
  if (!def) throw bad(`Unknown event type ${btn.eventType}`, 'unknown_event_type');
  if (!btn.id || !btn.occurredAt || btn.category !== def.category) throw bad('Event is missing required fields', 'invalid_event');
  if (Math.abs(nowSec() - (payload.iat || 0)) > 7 * 86400 && !body.backfill) throw bad('Event is too old or in the future', 'invalid_event');

  // idempotent: the same event twice gets the same receipt
  const dup = await db.one('select * from registry_events where event_id=$1', [btn.id]);
  if (dup) { const rc = await receipt(dup); return { receipt: rc, receipt_pq: await companion(rc, registryDid()), outcome: outcomeOf(dup), duplicate: true }; }

  let pub;
  try { pub = await resolveKey(header.kid); } catch (e) { throw bad(`Cannot resolve the actor's key: ${e.message}`, 'invalid_event'); }
  if (!verifyJwtSignature(ev, pub.publicJwk)) throw bad('Signature does not verify', 'invalid_signature');
  // post-quantum companion (ML-DSA): checked when present, required under CRYPTO_POLICY=pq-required
  const pqCheck = await verifyCompanion(jws, body.event_pq || null, { expectDid: btn.actor });
  if ((pqCheck.present && !pqCheck.ok) || !pqCheck.ok) throw bad(pqCheck.detail, 'invalid_signature');

  const role = await actorRole(btn.actor);
  const allowed = def.emittedBy;
  if (role === 'wallet' && !allowed.includes('wallet')) throw bad(`A wallet may not emit ${btn.eventType}`, 'not_authorised');
  if ((role === 'issuer' || role === 'issuer_unlisted') && !allowed.includes('issuer')) throw bad(`An issuer may not emit ${btn.eventType}`, 'not_authorised');
  if (role === 'verifier' && !allowed.includes('verifier')) throw bad(`A verifier may not emit ${btn.eventType}`, 'not_authorised');
  const sourceTag = SOURCE[role];

  let stored;
  let outcome = {};
  await db.tx(async (t) => {
    await t.query('select pg_advisory_xact_lock(7003)');
    const prev = await t.one('select hash from registry_events order by seq desc limit 1');
    const prevHash = prev?.hash || 'genesis';
    const hash = sha256b64u(prevHash + jws);
    stored = await t.one(
      `insert into registry_events(event_id,event_type,category,actor_did,subject_ref,doc_key,credential_ref,consent_ref,occurred_at,payload,jws,prev_hash,hash,pq)
       values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13,$14::jsonb) returning *`,
      [btn.id, btn.eventType, btn.category, btn.actor, btn.subject || null, btn.document?.key || null, btn.credential || null, btn.consent || null,
        btn.occurredAt, j({ ...btn, sourceTag, actorRole: role }), jws, prevHash, hash, pqCheck.present ? j(body.event_pq) : null]);
    outcome = await applyState(t, stored, btn);
    if (Object.keys(outcome).length) {
      await t.query("update registry_events set payload = payload || $2::jsonb where seq=$1", [stored.seq, j({ outcome })]);
      stored.payload = { ...stored.payload, outcome };
    }
  });
  const rc = await receipt(stored);
  return { receipt: rc, receipt_pq: await companion(rc, registryDid()), outcome };
}

const outcomeOf = (row) => row.payload?.outcome || {};

async function receipt(row) {
  const signer = await getSigner(`${registryDid()}#key-1`);
  return signer.signJwt({ typ: 'btn-receipt+jwt' }, {
    iss: registryDid(), iat: nowSec(), event_id: row.event_id, event_type: row.event_type, seq: Number(row.seq), hash: row.hash,
    received_at: new Date(row.received_at).toISOString(), source_tag: row.payload?.sourceTag, outcome: row.payload?.outcome || undefined,
  });
}

// ---------------------------------------------------------------- derived state
async function applyState(t, row, btn) {
  const d = btn.data || {};
  const seq = row.seq;
  // Consent Registry
  if (btn.category === 'consent' && btn.consent) {
    if (btn.eventType === 'CONSENT_GRANTED') {
      await t.query(
        `insert into registry_consents(consent_id,grantor_did,entity_did,verifier_did,consent_type,purpose_code,receipt_hash,valid_from,valid_until,max_uses,status,last_event_seq)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'active',$11) on conflict (consent_id) do nothing`,
        [btn.consent, btn.actor, btn.subject || btn.actor, d.verifier || 'unknown', d.consentType || 'one_time', d.purposeCode || null,
          d.receiptHash || 'none', d.validFrom || null, d.validUntil || null, d.maxUses ?? null, seq]);
      return {};
    }
    const c = await t.one('select * from registry_consents where consent_id=$1', [btn.consent]);
    if (!c) return { warning: 'consent not registered' };
    if (c.grantor_did !== btn.actor) return { warning: 'only the wallet that gave a consent can change it' };
    const status = { CONSENT_REVOKED: 'revoked', CONSENT_EXPIRED: 'expired', CONSENT_EXHAUSTED: 'exhausted' }[btn.eventType];
    if (status) await t.query('update registry_consents set status=$2, updated_at=now(), last_event_seq=$3 where consent_id=$1', [btn.consent, status, seq]);
    if (btn.eventType === 'CONSENT_USED') await t.query('update registry_consents set use_count=use_count+1, updated_at=now(), last_event_seq=$2 where consent_id=$1', [btn.consent, seq]);
    return {};
  }
  // Document state (duplicate-financing guard)
  const key = btn.document?.key;
  if (!key) return {};
  await t.query('insert into registry_documents(doc_key,doc_type,last_event_seq) values($1,$2,$3) on conflict (doc_key) do update set last_event_seq=excluded.last_event_seq, updated_at=now()',
    [key, btn.document.type || null, seq]);
  if (btn.category !== 'financing') return {};
  const doc = await t.one('select * from registry_documents where doc_key=$1 for update', [key]);
  const mine = doc.financed_by === btn.actor;
  switch (btn.eventType) {
    case 'FINANCING_REQUESTED':
      if (doc.financing_state === 'none' || doc.financing_state === 'closed' || mine) {
        await t.query("update registry_documents set financing_state=case when financing_state='financed' then 'financed' else 'locked' end, financed_by=$2, financing_ref=$3, updated_at=now() where doc_key=$1", [key, btn.actor, btn.consent || btn.id]);
        return { lock: { granted: true, state: 'locked' } };
      }
      return { lock: { granted: false, state: doc.financing_state, heldBy: doc.financed_by, since: doc.updated_at } };
    case 'INVOICE_FINANCED':
    case 'FINANCE_DISBURSED':
    case 'FINANCE_REPAID':
      if (!mine) return { warning: 'this financier does not hold the lock' };
      await t.query("update registry_documents set financing_state='financed', updated_at=now() where doc_key=$1", [key]);
      return { state: 'financed' };
    case 'FINANCING_DECLINED':
    case 'FINANCING_CLOSED':
      if (!mine) return { warning: 'this financier does not hold the lock' };
      await t.query("update registry_documents set financing_state=$2, financed_by=null, financing_ref=null, updated_at=now() where doc_key=$1", [key, btn.eventType === 'FINANCING_CLOSED' ? 'closed' : 'none']);
      return { state: btn.eventType === 'FINANCING_CLOSED' ? 'closed' : 'none' };
    default:
      return {};
  }
}

// ---------------------------------------------------------------- queries (public: pointers and hashes only)
const pub = (r) => ({
  seq: Number(r.seq), id: r.event_id, type: r.event_type, category: r.category, actor: r.actor_did, sourceTag: r.payload?.sourceTag,
  subject: r.subject_ref, document: r.doc_key, credential: r.credential_ref, consent: r.consent_ref,
  occurredAt: r.occurred_at, receivedAt: r.received_at, data: r.payload?.data || {}, outcome: r.payload?.outcome, hash: r.hash, prevHash: r.prev_hash,
});
export async function query({ doc, credential, consent, actor, subject, type, after, limit } = {}) {
  const where = []; const args = [];
  const add = (sql, v) => { args.push(v); where.push(sql.replace('?', `$${args.length}`)); };
  if (doc) add('doc_key = ?', doc);
  if (credential) add('credential_ref = ?', credential);
  if (consent) add('consent_ref = ?', consent);
  if (actor) add('actor_did = ?', actor);
  if (subject) add('subject_ref = ?', subject);
  if (type) add('event_type = ?', type);
  if (after) add('seq > ?', Number(after));
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  const rows = await db.query(`select * from registry_events ${where.length ? `where ${where.join(' and ')}` : ''} order by seq desc limit ${lim}`, args);
  return rows.map(pub);
}
export async function getEvent(id) {
  const r = await db.one('select * from registry_events where event_id=$1', [id]);
  if (!r) throw notFound('Event not found');
  return { ...pub(r), jws: r.jws };
}
export async function consentStatus(id) {
  const c = await db.one('select * from registry_consents where consent_id=$1', [id]);
  if (!c) throw notFound('Consent not registered');
  let status = c.status;
  if (status === 'active' && c.valid_until && new Date(c.valid_until) < new Date()) status = 'expired';
  const body = { consentId: c.consent_id, status, consentType: c.consent_type, purposeCode: c.purpose_code, grantor: c.grantor_did, verifier: c.verifier_did,
    receiptHash: c.receipt_hash, validFrom: c.valid_from, validUntil: c.valid_until, maxUses: c.max_uses, useCount: c.use_count, updatedAt: c.updated_at };
  const signer = await getSigner(`${registryDid()}#key-1`);
  return { ...body, statusToken: signer.signJwt({ typ: 'btn-consent-status+jwt' }, { iss: registryDid(), iat: nowSec(), exp: nowSec() + 300, consent: c.consent_id, status, receipt_hash: c.receipt_hash }) };
}
export async function documentState(key) {
  const d = await db.one('select * from registry_documents where doc_key=$1', [key]);
  const events = await query({ doc: key, limit: 200 });
  if (!d) return { docKey: key, known: false, financing: { state: 'none' }, events: [] };
  return { docKey: key, known: true, docType: d.doc_type, firstSeen: d.first_seen, financing: { state: d.financing_state, heldBy: d.financed_by, since: d.updated_at }, events };
}
export async function verifyChain() {
  const rows = await db.query('select prev_hash, hash, jws from registry_events order by seq asc');
  let prev = 'genesis';
  for (let i = 0; i < rows.length; i++) {
    if (rows[i].prev_hash !== prev || rows[i].hash !== sha256b64u(prev + rows[i].jws)) return { ok: false, brokenAt: i + 1, events: rows.length };
    prev = rows[i].hash;
  }
  return { ok: true, events: rows.length, head: prev };
}
// ---------------------------------------------------------------- quantum-safe checkpoints
// The hash chain (SHA-256) is already quantum-resistant. A checkpoint signs its head with two post-quantum schemes
// built on different maths: ML-DSA (lattices, FIPS 204; -65 by default, -87 in the high profile) and SLH-DSA (hash functions only, FIPS 205; SHA2-128s by default),
// plus the classical Ed25519 key. Anyone can later prove the log up to that point was not rewritten.
export async function createCheckpoint({ force = false } = {}) {
  const head = await db.one('select seq, hash from registry_events order by seq desc limit 1');
  if (!head) return null;
  const last = await db.one('select * from registry_checkpoints order by seq desc limit 1');
  if (last && Number(last.upto_seq) === Number(head.seq) && !force) return shapeCheckpoint(last);
  const count = (await db.one('select count(*)::int as n from registry_events')).n;
  const statement = { type: 'BTNRegistryCheckpoint', spec: 'BTN-RC/1.0', registry: registryDid(), uptoSeq: Number(head.seq), headHash: head.hash, eventCount: count, createdAt: new Date().toISOString() };
  const msg = canonicalize(statement);
  const jws = (await getSigner(`${registryDid()}#key-1`)).signJwt({ typ: 'btn-checkpoint+jwt' }, { iss: registryDid(), iat: nowSec(), checkpoint: statement });
  const sigMldsa = await pqSignDetached(registryDid(), msg, config.pqAlg);
  const sigSlh = await pqSignDetached(registryDid(), msg, config.pqBackupAlg);
  const row = await db.one('insert into registry_checkpoints(upto_seq, head_hash, event_count, statement, sig_mldsa, sig_slh) values($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb) returning *',
    [head.seq, head.hash, count, j({ ...statement, jws }), j(sigMldsa), j(sigSlh)]);
  return shapeCheckpoint(row);
}
const shapeCheckpoint = (r) => ({ seq: Number(r.seq), statement: (({ jws, ...st }) => st)(r.statement), jws: r.statement.jws, signatures: { [r.sig_mldsa?.alg || 'ML-DSA-65']: r.sig_mldsa, [r.sig_slh?.alg || 'SLH-DSA-SHA2-128s']: r.sig_slh } }); // keyed by the algorithm each signature says it uses, so checkpoints signed under another profile still verify // eslint-disable-line no-unused-vars
export async function latestCheckpoint() {
  const r = await db.one('select * from registry_checkpoints order by seq desc limit 1');
  return r ? shapeCheckpoint(r) : null;
}
/** Re-check the newest checkpoint: both post-quantum signatures, and that the event log still hashes to its head. */
export async function verifyCheckpoint() {
  const cp = await latestCheckpoint();
  if (!cp) return { ok: false, detail: 'No checkpoint yet' };
  const msg = canonicalize(cp.statement);
  // every post-quantum signature on the checkpoint must verify (normally one lattice and one hash-based)
  const sigChecks = {};
  for (const [alg, sig] of Object.entries(cp.signatures)) sigChecks[alg] = await pqVerifyDetached(sig, msg, { expectDid: registryDid() });
  const sigsOk = Object.keys(sigChecks).length >= 2 && Object.values(sigChecks).every((c) => c.ok);
  const rows = await db.query('select seq, prev_hash, hash, jws from registry_events where seq <= $1 order by seq asc', [cp.statement.uptoSeq]);
  let prev = 'genesis'; let chainOk = true;
  for (const r of rows) { if (r.prev_hash !== prev || r.hash !== sha256b64u(prev + r.jws)) { chainOk = false; break; } prev = r.hash; }
  chainOk = chainOk && prev === cp.statement.headHash && rows.length === cp.statement.eventCount;
  return { ok: sigsOk && chainOk, checkpoint: cp.statement, checks: { ...sigChecks, chain: { ok: chainOk, detail: chainOk ? `${rows.length} events hash to the signed head` : 'The event log no longer matches the signed head' } } };
}

export async function stats() {
  const byCat = await db.query('select category, count(*)::int as n from registry_events group by category order by category');
  const consents = await db.query('select status, count(*)::int as n from registry_consents group by status');
  const docs = await db.query('select financing_state, count(*)::int as n from registry_documents group by financing_state');
  return { byCategory: byCat, consents, documents: docs, chain: await verifyChain() };
}
