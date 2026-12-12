import { db } from '../db.js';
import { config } from '../config.js';
import { uuid, bad, forbidden, notFound } from '../lib/util.js';
import { hashPassword, checkPassword } from '../lib/crypto.js';
import { createKey, didDocument, fullDidDocument } from '../lib/keystore.js';
import { walletDid, memberDid } from '../lib/did.js';
import { audit } from './audit.js';

export const normEmail = (e) => String(e || '').trim().toLowerCase();

function checkPasswordStrength(pw) {
  if (typeof pw !== 'string' || pw.length < 10) throw bad('Password must be at least 10 characters', 'weak_password');
  if (!/[A-Za-z]/.test(pw) || !/[0-9]/.test(pw)) throw bad('Password must contain letters and numbers', 'weak_password');
}

export async function createUser({ email, name, password, role = 'user' }) {
  email = normEmail(email);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad('Enter a valid email address', 'bad_email');
  if (!name || String(name).trim().length < 2) throw bad('Enter a name', 'bad_name');
  checkPasswordStrength(password);
  if (await db.one('select 1 as x from users where email=$1', [email])) throw bad('An account with this email already exists', 'email_taken');
  const id = uuid();
  await db.query('insert into users(id,email,name,password_hash,role) values($1,$2,$3,$4,$5)', [id, email, String(name).trim(), hashPassword(password), role]);
  return { id, email, name: String(name).trim(), role };
}

export async function login(email, password) {
  const u = await db.one('select * from users where email=$1', [normEmail(email)]);
  if (u?.locked_until && new Date(u.locked_until) > new Date()) throw forbidden('Too many failed attempts. Try again in 15 minutes.');
  if (!u || !checkPassword(String(password || ''), u.password_hash)) {
    if (u) {
      const fails = u.failed_logins + 1;
      await db.query('update users set failed_logins=$2, locked_until=$3 where id=$1', [u.id, fails >= 8 ? 0 : fails, fails >= 8 ? new Date(Date.now() + 15 * 60000) : null]);
    }
    await audit({ actor: normEmail(email), action: 'login.failed' });
    throw new HttpErr401();
  }
  await db.query('update users set failed_logins=0, locked_until=null where id=$1', [u.id]);
  await audit({ actor: u.email, action: 'login.ok' });
  return u;
}
class HttpErr401 extends Error {
  constructor() { super('Email or password is incorrect'); this.status = 401; this.code = 'bad_login'; }
}

export async function changePassword(userId, current, next) {
  const u = await db.one('select * from users where id=$1', [userId]);
  if (!checkPassword(current || '', u.password_hash)) throw bad('Current password is incorrect', 'bad_password');
  checkPasswordStrength(next);
  await db.query('update users set password_hash=$2, token_version=token_version+1 where id=$1', [userId, hashPassword(next)]);
  await audit({ actor: u.email, action: 'password.changed' });
}

async function addMemberKeys(t, walletId, userId) {
  const did = memberDid(walletId, userId);
  const key = await createKey('member', `${walletId}:${userId}`, did, t);
  return { did, key };
}

// A wallet = one entity. The creator becomes its owner and gets a sub-DID.
export async function createWallet(user, { name, iec }) {
  if (!name || name.trim().length < 2) throw bad('Enter the entity name', 'bad_name');
  if (iec && !/^[A-Z0-9]{10}$/.test(iec)) throw bad('IEC must be 10 letters/digits (capitals)', 'bad_iec');
  const id = uuid();
  const did = walletDid(id);
  await db.tx(async (t) => {
    await t.query('insert into wallets(id,name,iec,did) values($1,$2,$3,$4)', [id, name.trim(), iec || null, did]);
    await createKey('wallet', id, did, t);
    const m = await addMemberKeys(t, id, user.id);
    await t.query('insert into wallet_members(wallet_id,user_id,role,sub_did) values($1,$2,$3,$4)', [id, user.id, 'owner', m.did]);
  });
  await audit({ walletId: id, actor: user.email, action: 'wallet.created', target: did, detail: { name, iec } });
  return getWallet(id);
}

export const getWallet = (id) => db.one('select * from wallets where id=$1', [id]);

export async function listWalletsFor(userId) {
  return db.query(
    `select w.id, w.name, w.iec, w.did, m.role, m.sub_did from wallets w join wallet_members m on m.wallet_id=w.id
     where m.user_id=$1 order by w.created_at`, [userId]);
}

export async function membership(walletId, userId) {
  return db.one('select * from wallet_members where wallet_id=$1 and user_id=$2', [walletId, userId]);
}

export async function listMembers(walletId) {
  return db.query(
    `select u.id as user_id, u.name, u.email, m.role, m.sub_did, m.designation, m.created_at
     from wallet_members m join users u on u.id=m.user_id where m.wallet_id=$1 order by m.created_at`, [walletId]);
}

export async function addMember(walletId, actor, { email, name, password, role, designation }) {
  if (!['signer', 'viewer', 'owner'].includes(role)) throw bad('Role must be owner, signer or viewer', 'bad_role');
  email = normEmail(email);
  let user = await db.one('select * from users where email=$1', [email]);
  if (!user) user = await createUser({ email, name, password });
  if (await membership(walletId, user.id)) throw bad('This person is already a member of the wallet', 'already_member');
  await db.tx(async (t) => {
    const m = await addMemberKeys(t, walletId, user.id);
    await t.query('insert into wallet_members(wallet_id,user_id,role,sub_did,designation) values($1,$2,$3,$4,$5)', [walletId, user.id, role, m.did, designation || null]);
  });
  await audit({ walletId, actor: actor.email, action: 'member.added', target: email, detail: { role } });
  return { user_id: user.id };
}

export async function removeMember(walletId, actor, userId) {
  const m = await membership(walletId, userId);
  if (!m) throw notFound('Member not found');
  if (m.role === 'owner') {
    const owners = await db.one("select count(*)::int as n from wallet_members where wallet_id=$1 and role='owner'", [walletId]);
    if (owners.n <= 1) throw bad('A wallet must keep at least one owner', 'last_owner');
  }
  await db.query('delete from wallet_members where wallet_id=$1 and user_id=$2', [walletId, userId]);
  await audit({ walletId, actor: actor.email, action: 'member.removed', target: userId });
}

// ---- public DID documents ----
export async function walletDidDoc(id) {
  const w = await getWallet(id);
  if (!w) return null;
  const doc = await fullDidDocument(w.did);
  if (!doc) return null;
  // services: where verifiers may push a signed presentation request (BTN wallet inbox); the domain it is linked to
  // credential offer endpoint (machine-to-machine issuance, WE BUILD ADR) and registered delivery of business documents
  return { ...doc, service: [
    { id: `${w.did}#inbox`, type: 'BTNWalletInbox', serviceEndpoint: `${config.origin}/wallets/${w.id}/inbox` },
    { id: `${w.did}#credential-offer`, type: 'CredentialOfferEndpoint', serviceEndpoint: `${config.origin}/wallets/${w.id}/credential_offer` },
    { id: `${w.did}#delivery`, type: 'BTNRegisteredDelivery', serviceEndpoint: `${config.origin}/wallets/${w.id}/deliveries` },
    { id: `${w.did}#linked-domain`, type: 'LinkedDomains', serviceEndpoint: { origins: [config.origin] } }] };
}
export async function memberDidDoc(walletId, userId) {
  const did = memberDid(walletId, userId);
  return fullDidDocument(did);
}

export async function bootstrapAdmin() {
  if (!config.adminEmail || !config.adminPassword) return;
  const exists = await db.one('select 1 as x from users where email=$1', [config.adminEmail]);
  if (exists) return;
  await createUser({ email: config.adminEmail, name: 'Platform Admin', password: config.adminPassword, role: 'admin' });
  console.log(`Platform admin created: ${config.adminEmail}`);
}
