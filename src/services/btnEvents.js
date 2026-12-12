import { db, j } from '../db.js';
import { config } from '../config.js';
import { pqSignerFor, companionWith } from '../lib/pq.js';
import { enqueueEvent } from './apps.js';
import { getSigner } from '../lib/keystore.js';
import { request as httpRequest } from '../lib/safefetch.js';
import { parseJwt } from '../lib/crypto.js';
import { uuid, nowSec, sha256b64u } from '../lib/util.js';
import { EVENT_INDEX } from './btnEventTypes.js';

// ----------------------------------------------------------------------------
// BTN event outbox.
//
// 1. Something happens (credential received, consent given, invoice financed ...).
// 2. emit() builds a BTNTradeEvent, signs it with the actor's DID key (JWT, typ btn-event+jwt),
//    chains it to the actor's previous event (hash chain) and stores it in btn_events.
// 3. deliver() posts pending events to the BTN Event Registry (BTN_REGISTRY_URL), which
//    verifies the signature, appends it to its own chain and returns a signed receipt.
//    Failed deliveries are retried with back-off; nothing is lost if the registry is down.
// ----------------------------------------------------------------------------

export const SPEC = 'BTNTradeEvent/1.0';

// A document key identifies the same business document across issuers, wallets and banks
// without revealing it: sha256 of a normalised business identifier.
// (Production: use a keyed hash (HMAC) with a registry-held pepper so keys cannot be guessed.)
const norm = (s) => String(s ?? '').trim().toUpperCase();
const key = (kind, ...parts) => `${kind}:${sha256b64u(`btn:doc:v1|${kind}|${parts.map(norm).join('|')}`)}`;
export function docKeyFor(type, claims = {}) {
  switch (type) {
    case 'InvoiceCredential': return { docType: 'invoice', docKey: key('invoice', claims.sellerIec, claims.invoiceNumber) };
    case 'CreditNoteCredential':
    case 'DebitNoteCredential': return { docType: 'invoice', docKey: key('invoice', claims.sellerIec || claims.iec, claims.refersToInvoice?.invoiceNumber) };
    case 'ShippingBillCredential': return { docType: 'shipping_bill', docKey: key('shipping_bill', claims.iec, claims.shippingBillNumber) };
    case 'IRMCredential': return { docType: 'invoice', docKey: key('invoice', claims.iec, (claims.invoiceRefs || [])[0]?.invoiceNumber) };
    case 'IECDIACredential':
    case 'DSACredential': return { docType: 'entity', docKey: key('entity', claims.iec) };
    default: return { docType: 'other', docKey: null };
  }
}
export const invoiceDocKey = (iec, invoiceNumber) => key('invoice', iec, invoiceNumber);

let timer = null;
const soon = () => { if (!config.btnEvents || timer) return; timer = setTimeout(() => { timer = null; deliver().catch(() => {}); }, 50); timer.unref?.(); };

/**
 * Emit one signed event.
 * @param {object} e
 *   actorDid   DID of the organisation or wallet that caused it (its key-1 signs)
 *   walletId   when the actor is a wallet (for the wallet's own event list)
 *   type       an EVENT_TYPES type
 *   subjectRef DID of the entity the event is about (pseudonymous)
 *   credentialRef credential id (jti), docKey, docType, consentRef
 *   data       extra non-personal fields listed for that type
 *   now        deliver immediately and return the registry receipt (used where the answer matters, e.g. financing lock)
 */
export async function emit({ actorDid, walletId = null, type, subjectRef = null, credentialRef = null, docKey = null, docType = null, consentRef = null, data = {}, now = false }) {
  try {
    const def = EVENT_INDEX[type];
    if (!def) throw new Error(`Unknown BTN event type ${type}`);
    const clean = Object.fromEntries(Object.entries(data).filter(([k, v]) => def.data.includes(k) && v !== undefined && v !== null));
    const id = uuid();
    const occurredAt = new Date().toISOString();
    let row;
    const signer = await getSigner(`${actorDid}#key-1`); // load the keys outside the transaction
    const pqSigner = await pqSignerFor(actorDid);
    await db.tx(async (t) => {
      await t.query('select pg_advisory_xact_lock(7002)');
      const prev = await t.one('select hash, seq from btn_events where actor_did=$1 order by seq desc limit 1', [actorDid]);
      const prevHash = prev?.hash || 'genesis';
      const payload = {
        spec: SPEC, type: 'BTNTradeEvent', id: `urn:uuid:${id}`, eventType: type, category: def.category, occurredAt,
        actor: actorDid, ...(subjectRef ? { subject: subjectRef } : {}),
        ...(credentialRef ? { credential: credentialRef } : {}), ...(docKey ? { document: { key: docKey, type: docType } } : {}),
        ...(consentRef ? { consent: consentRef } : {}), data: clean, prev: prevHash,
      };
      const jws = signer.signJwt({ typ: 'btn-event+jwt' }, { iss: actorDid, jti: payload.id, iat: nowSec(), btn: payload });
      const pq = companionWith(pqSigner, jws);
      const hash = sha256b64u(prevHash + jws);
      row = { id, payload, jws, hash, pq };
      await t.query(
        `insert into btn_events(id,wallet_id,actor_did,event_type,category,subject_ref,doc_key,credential_ref,consent_ref,occurred_at,payload,jws,prev_hash,hash,delivery,pq)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15,$16::jsonb)`,
        [id, walletId, actorDid, type, def.category, subjectRef, docKey, credentialRef, consentRef, occurredAt, j(payload), jws, prevHash, hash, config.btnEvents ? 'pending' : 'disabled', pq ? j(pq) : null]);
    });
    if (walletId) enqueueEvent(walletId, { ...row, pq: row.pq }).catch(() => {}); // webhooks for connected apps
    if (now && config.btnEvents) return await deliverOne(await db.one('select * from btn_events where id=$1', [row.id]));
    soon();
    return { id: row.id, queued: true };
  } catch (err) {
    // Events must never break the action that caused them. They are logged and can be re-sent.
    console.error('btn event not recorded', type, err.message);
    return { error: err.message };
  }
}

async function deliverOne(row) {
  try {
    const r = await httpRequest(`${config.btnRegistryUrl}/events`, { method: 'POST', body: { event: row.jws, ...(row.pq ? { event_pq: row.pq } : {}) } });
    if (r.status !== 200 && r.status !== 201) throw new Error(r.json?.error?.message || r.json?.error || `registry answered ${r.status}`);
    const receipt = r.json?.receipt;
    let decoded = null;
    try { decoded = parseJwt(receipt).payload; } catch { /* keep raw */ }
    await db.query("update btn_events set delivery='delivered', delivered_at=now(), attempts=attempts+1, last_error=null, receipt=$2::jsonb where id=$1", [row.id, j({ jwt: receipt, ...(r.json?.receipt_pq ? { pq: r.json.receipt_pq } : {}), ...decoded })]);
    return { id: row.id, delivered: true, receipt: decoded, outcome: r.json?.outcome || null };
  } catch (e) {
    await db.query("update btn_events set delivery='failed', attempts=attempts+1, last_error=$2 where id=$1", [row.id, e.message.slice(0, 300)]);
    return { id: row.id, delivered: false, error: e.message };
  }
}

// Deliver in order per actor. Failed events are retried up to 10 times.
let running = null;
export function deliver() {
  if (!config.btnEvents) return Promise.resolve({ delivered: 0 });
  if (running) return running;
  running = (async () => {
    let n = 0;
    try {
      const rows = await db.query("select * from btn_events where delivery in ('pending','failed') and attempts < 10 order by seq asc limit 200");
      for (const r of rows) { const out = await deliverOne(r); if (out.delivered) n++; }
    } finally { running = null; }
    return { delivered: n };
  })();
  return running;
}

// Deliver until nothing is waiting (a delivery already running may have started before the newest events).
export async function deliverAll() {
  let total = 0;
  for (let i = 0; i < 6; i++) {
    if (running) await running.catch(() => {});
    total += (await deliver()).delivered || 0;
    const left = (await db.one("select count(*)::int as n from btn_events where delivery = 'pending' and attempts < 10")).n;
    if (!left) break;
  }
  return { delivered: total };
}

export async function listWalletEvents(walletId, { limit = 200 } = {}) {
  const rows = await db.query('select * from btn_events where wallet_id=$1 order by seq desc limit $2', [walletId, limit]);
  return rows.map(shape);
}
export async function listActorEvents(actorDid, { limit = 200 } = {}) {
  return (await db.query('select * from btn_events where actor_did=$1 order by seq desc limit $2', [actorDid, limit])).map(shape);
}
export const shape = (r) => ({
  id: r.id, seq: Number(r.seq), type: r.event_type, category: r.category, actor: r.actor_did, occurredAt: r.occurred_at,
  subject: r.subject_ref, credential: r.credential_ref, document: r.doc_key, consent: r.consent_ref, data: r.payload?.data || {},
  delivery: r.delivery, attempts: r.attempts, lastError: r.last_error, deliveredAt: r.delivered_at, receipt: r.receipt, jws: r.jws, hash: r.hash, prevHash: r.prev_hash,
});

// Re-check an actor's local chain (each hash covers the previous hash and the signed event).
export async function verifyOutboxChain(actorDid) {
  const rows = await db.query('select prev_hash, hash, jws from btn_events where actor_did=$1 order by seq asc', [actorDid]);
  let prev = 'genesis';
  for (let i = 0; i < rows.length; i++) {
    if (rows[i].prev_hash !== prev || rows[i].hash !== sha256b64u(prev + rows[i].jws)) return { ok: false, brokenAt: i + 1, events: rows.length };
    prev = rows[i].hash;
  }
  return { ok: true, events: rows.length };
}
