import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { db, j } from '../db.js';
import { config } from '../config.js';
import { bad, uuid, notFound } from '../lib/util.js';
import { audit } from './audit.js';
import { recordStepUp } from './stepup.js';

// ----------------------------------------------------------------------------
// Passkeys (W3C WebAuthn Level 3 / FIDO2): sign-in without a password, and step-up for sensitive actions.
// A passkey is bound to this site's domain, so a look-alike phishing site or an automated agent cannot use it.
// ----------------------------------------------------------------------------

const rp = () => ({ rpName: 'BTN Open Wallet', rpID: new URL(config.origin).hostname, origin: config.origin });

async function saveChallenge(userId, kind, challenge) {
  await db.query('delete from webauthn_challenges where user_id=$1 and kind=$2', [userId, kind]);
  const id = uuid();
  await db.query('insert into webauthn_challenges(id,user_id,kind,challenge,expires_at) values($1,$2,$3,$4,$5)', [id, userId, kind, challenge, new Date(Date.now() + 5 * 60000)]);
  return id;
}
async function takeChallenge(userId, kind) {
  const r = await db.one('delete from webauthn_challenges where user_id=$1 and kind=$2 and expires_at > now() returning challenge', [userId, kind]);
  if (!r) throw bad('The passkey request expired. Try again.', 'challenge_expired');
  return r.challenge;
}

export async function listPasskeys(userId) {
  return db.query('select id, name, created_at, last_used_at from passkeys where user_id=$1 order by created_at', [userId]);
}

export async function registrationOptions(user) {
  const existing = await db.query('select id, transports from passkeys where user_id=$1', [user.id]);
  const o = await generateRegistrationOptions({
    rpName: rp().rpName, rpID: rp().rpID, userName: user.email, userDisplayName: user.name, userID: new TextEncoder().encode(user.id),
    attestationType: 'none', excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports || undefined })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' }, supportedAlgorithmIDs: [-7, -8, -257],
  });
  await saveChallenge(user.id, 'register', o.challenge);
  return o;
}

export async function registerPasskey(user, response, name) {
  const expectedChallenge = await takeChallenge(user.id, 'register');
  const v = await verifyRegistrationResponse({ response, expectedChallenge, expectedOrigin: rp().origin, expectedRPID: rp().rpID, requireUserVerification: true });
  if (!v.verified) throw bad('The passkey could not be verified', 'passkey_invalid');
  const { credential } = v.registrationInfo;
  await db.query('insert into passkeys(id,user_id,public_key,counter,transports,name) values($1,$2,$3,$4,$5::jsonb,$6)',
    [credential.id, user.id, Buffer.from(credential.publicKey).toString('base64url'), credential.counter, j(response.response?.transports || []), String(name || 'Passkey').slice(0, 60)]);
  await recordStepUp(user.id, 'passkey');
  await audit({ actor: user.email, action: 'passkey.registered', target: credential.id });
  return { id: credential.id };
}

export async function removePasskey(user, id) {
  const r = await db.one('delete from passkeys where id=$1 and user_id=$2 returning id', [id, user.id]);
  if (!r) throw notFound('Passkey not found');
  await audit({ actor: user.email, action: 'passkey.removed', target: id });
}

/** Options for a step-up (signed-in user) or a passwordless sign-in (no user: discoverable credential). */
export async function authenticationOptions(user) {
  const creds = user ? await db.query('select id, transports from passkeys where user_id=$1', [user.id]) : [];
  if (user && !creds.length) throw bad('You have no passkey yet', 'no_passkey');
  const o = await generateAuthenticationOptions({ rpID: rp().rpID, userVerification: 'required', allowCredentials: creds.map((c) => ({ id: c.id, transports: c.transports || undefined })) });
  if (user) await saveChallenge(user.id, 'auth', o.challenge);
  else { // passwordless sign-in: no user yet, so the challenge is kept in memory for 5 minutes
    for (const [k, t] of pending) if (t < Date.now()) pending.delete(k);
    pending.set(o.challenge, Date.now() + 5 * 60000);
  }
  return o;
}
const pending = new Map();

export async function authenticate(user, response) {
  const pk = await db.one('select * from passkeys where id=$1', [response?.id]);
  if (!pk || (user && pk.user_id !== user.id)) throw bad('Unknown passkey', 'passkey_invalid');
  let expectedChallenge;
  if (user) expectedChallenge = await takeChallenge(user.id, 'auth');
  else {
    const c = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString()).challenge;
    if (!pending.has(c) || pending.get(c) < Date.now()) throw bad('The passkey request expired. Try again.', 'challenge_expired');
    pending.delete(c); expectedChallenge = c;
  }
  const v = await verifyAuthenticationResponse({ response, expectedChallenge, expectedOrigin: rp().origin, expectedRPID: rp().rpID, requireUserVerification: true,
    credential: { id: pk.id, publicKey: Buffer.from(pk.public_key, 'base64url'), counter: Number(pk.counter), transports: pk.transports || undefined } });
  if (!v.verified) throw bad('The passkey could not be verified', 'passkey_invalid');
  await db.query('update passkeys set counter=$2, last_used_at=now() where id=$1', [pk.id, v.authenticationInfo.newCounter]);
  await recordStepUp(pk.user_id, 'passkey');
  return { userId: pk.user_id };
}
