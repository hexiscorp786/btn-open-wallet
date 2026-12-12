import { db } from '../db.js';
import { config } from '../config.js';

// ----------------------------------------------------------------------------
// "A real person confirmed this, just now." Sensitive actions and risky shares need a recent step-up:
//   - with a passkey when the person has one (phishing-resistant, cannot be done by a script or an AI agent), else
//   - by entering the password again (or having just signed in).
// App and agent tokens can never step up: what they ask for waits for a person to approve.
// ----------------------------------------------------------------------------

export async function recordStepUp(userId, method) {
  await db.query('insert into step_ups(user_id, at, method) values($1, now(), $2) on conflict (user_id) do update set at=now(), method=$2', [userId, method]);
}

export async function hasPasskey(userId) {
  return !!(await db.one('select 1 as x from passkeys where user_id=$1 limit 1', [userId]));
}

/** Is there a recent enough step-up? A person with a passkey must have used it. */
export async function steppedUp(userId) {
  const r = await db.one('select at, method from step_ups where user_id=$1', [userId]);
  if (!r) return { ok: false };
  const fresh = Date.now() - new Date(r.at).getTime() < config.stepUpMinutes * 60000;
  const strongEnough = r.method === 'passkey' || !(await hasPasskey(userId));
  return { ok: fresh && strongEnough, method: r.method, at: r.at };
}

export function stepUpError(reasons, methods) {
  const e = new Error('Please confirm it is you');
  e.status = 428; e.code = 'step_up_required'; e.detail = { reasons, methods };
  return e;
}

/** Throws 428 step_up_required unless the person stepped up recently. */
export async function requireStepUp(user, reasons = ['This is a sensitive action']) {
  if (!user || config.stepUpMode === 'off') return;
  const s = await steppedUp(user.id);
  if (s.ok) return;
  throw stepUpError(reasons, (await hasPasskey(user.id)) ? ['passkey'] : ['password', 'passkey_register']);
}

// ---------------------------------------------------------------- risk for a share
const PURPOSE_RISK = new Set(['third_party', 'cross_border']);
export async function shareRisk(wallet, user, { q, terms, safety }) {
  const reasons = [];
  if (config.stepUpMode === 'always') reasons.push('Every share needs confirmation on this wallet');
  const n = (await db.one("select count(*)::int as n from consents where wallet_id=$1 and status <> 'declined' and created_at > now() - interval '1 hour'", [wallet.id])).n;
  if (n >= config.shareVelocityLimit) reasons.push(`Unusually many shares in the last hour (${n})`);
  if (terms?.type === 'standing') reasons.push('A standing permission lets the verifier ask again without you');
  if (terms?.thirdParty) reasons.push('You allow the verifier to pass the details on');
  if (terms?.crossBorder) reasons.push('You allow the details to leave India');
  for (const w of safety?.warnings || []) if (!/did not prove who it is/.test(w)) reasons.push(w);
  if (!q?.verifiedIdentity && safety?.firstContact) reasons.push('First contact with a verifier that did not prove who it is');
  return [...new Set(reasons)].filter((r) => !PURPOSE_RISK.has(r));
}
