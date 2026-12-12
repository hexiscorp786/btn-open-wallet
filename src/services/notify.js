import { db } from '../db.js';
import { getSigner } from '../lib/keystore.js';
import { companion } from '../lib/pq.js';
import { request } from '../lib/safefetch.js';
import { nowSec, uuid } from '../lib/util.js';
import { audit } from './audit.js';
import { emit } from './btnEvents.js';

// Signed notice from a wallet to a verifier that was given a credential earlier.
// Only sent where the exporter ticked "tell this bank about updates" when consenting.
export async function sendNotice(consent, body) {
  try {
    const w = await db.one('select did from wallets where id=$1', [consent.wallet_id]);
    const signer = await getSigner(`${w.did}#key-1`);
    const jwt = signer.signJwt({ typ: 'el-notice+jwt' }, { iss: w.did, aud: consent.verifier_id, iat: nowSec(), jti: uuid(), consent: consent.id, ...body });
    const pq = await companion(jwt, w.did);
    const r = await request(consent.notify_url, { method: 'POST', body: { notice: jwt, ...(pq ? { notice_pq: pq } : {}) } });
    await audit({ walletId: consent.wallet_id, actor: 'system', action: 'notice.sent', target: consent.verifier_id, detail: { event: body.event, status: r.status } });
    await emit({ actorDid: w.did, walletId: consent.wallet_id, type: 'UPDATE_NOTICE_SENT', subjectRef: w.did, consentRef: consent.parent_id || consent.id, credentialRef: body.jti || null, data: { event: body.event, to: consent.verifier_id } });
  } catch (e) {
    await audit({ walletId: consent.wallet_id, actor: 'system', action: 'notice.failed', target: consent.verifier_id, detail: { event: body.event, error: e.message } });
  }
}
