import { db, j } from '../db.js';
import { config } from '../config.js';
import { bad, forbidden, notFound, uuid, randomToken, sha256b64u } from '../lib/util.js';
import { request as httpRequest } from '../lib/safefetch.js';
import { hybridSignJwt } from '../lib/pq.js';
import { clean } from '../lib/untrusted.js';
import { audit } from './audit.js';
import { requireStepUp } from './stepup.js';

// ----------------------------------------------------------------------------
// Connected apps and AI agents.
//
// A web app (a bank portal, an ERP, a marketplace) or an AI agent gets its own scoped token for ONE wallet.
// It can read and prepare; it can never share on its own. Anything that sends data out becomes an approval that a
// person confirms in the wallet with a step-up (passkey). Every call is rate limited and written to the audit log.
// Webhooks deliver the wallet's signed BTN events (Ed25519 + ML-DSA-65), so the receiver can check them.
// ----------------------------------------------------------------------------

export const SCOPES = {
  'credentials:read': 'See which credentials the wallet holds and what they say (never the signed files)',
  'credentials:receive': 'Collect credentials from offers into the wallet',
  'presentations:prepare': 'Read requests and prepare answers; a person approves every answer',
  'events:read': 'Receive the wallet\'s signed BTN events (webhook)',
  verify: 'Check credentials',
};
const KINDS = ['web_app', 'agent'];

const okOrigin = (o) => { try { const u = new URL(o); return (u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname))) && u.origin === o; } catch { return false; } };
const shape = (a) => ({ id: a.id, kind: a.kind, name: a.name, origins: a.origins, scopes: a.scopes, webhookUrl: a.webhook_url, ratePerMin: a.rate_per_min, requireHuman: a.require_human,
  createdAt: a.created_at, expiresAt: a.expires_at, revokedAt: a.revoked_at, lastUsedAt: a.last_used_at, status: a.revoked_at ? 'revoked' : a.expires_at && new Date(a.expires_at) < new Date() ? 'expired' : 'active' });

export async function createApp(wallet, user, { kind = 'web_app', name, origins = [], scopes = [], webhookUrl = null, ratePerMin = 30, days = 90 } = {}) {
  await requireStepUp(user, ['Connecting an app or agent to this wallet']);
  if (!KINDS.includes(kind)) throw bad('kind must be web_app or agent', 'bad_request');
  const nm = clean(name, 60).text;
  if (!nm) throw bad('Give the app a name', 'bad_request');
  const os = [...new Set([].concat(origins || []).map((o) => String(o).trim().replace(/\/+$/, '')).filter(Boolean))];
  const badO = os.filter((o) => !okOrigin(o));
  if (badO.length) throw bad(`Not a valid web origin (https://name.example): ${badO.join(', ')}`, 'bad_request');
  const sc = [...new Set([].concat(scopes || []))];
  const badS = sc.filter((x) => !SCOPES[x]);
  if (badS.length || !sc.length) throw bad(`Choose scopes from: ${Object.keys(SCOPES).join(', ')}`, 'bad_request');
  if (webhookUrl && !/^https:\/\//.test(webhookUrl) && !(config.allowHttp && /^http:\/\//.test(webhookUrl))) throw bad('The webhook address must be https', 'bad_request');
  const token = `btnapp_${randomToken(32)}`;
  const id = uuid();
  const rate = Math.max(1, Math.min(600, Number(ratePerMin) || 30));
  const until = days ? new Date(Date.now() + Math.min(365, Number(days)) * 86400000) : null;
  await db.query('insert into apps(id,wallet_id,kind,name,origins,scopes,token_hash,webhook_url,rate_per_min,require_human,created_by,expires_at) values($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,true,$10,$11)',
    [id, wallet.id, kind, nm, j(os), j(sc), sha256b64u(token), webhookUrl || null, rate, user.id, until]);
  await audit({ walletId: wallet.id, actor: user.email, action: 'app.connected', target: id, detail: { kind, name: nm, scopes: sc, origins: os } });
  return { app: shape(await db.one('select * from apps where id=$1', [id])), token };
}

export async function listApps(walletId) {
  return (await db.query('select * from apps where wallet_id=$1 order by created_at desc', [walletId])).map(shape);
}
export async function revokeApp(wallet, user, id) {
  const r = await db.one('update apps set revoked_at=now() where id=$1 and wallet_id=$2 and revoked_at is null returning id', [id, wallet.id]);
  if (!r) throw notFound('App not found');
  await db.query("update app_approvals set status='expired' where app_id=$1 and status='pending'", [id]);
  await audit({ walletId: wallet.id, actor: user.email, action: 'app.revoked', target: id });
}

/** Token -> app, with expiry, origin and rate checks. Throws 401 / 403 / 429. */
export async function authenticateApp(token, origin) {
  const a = await db.one('select * from apps where token_hash=$1', [sha256b64u(String(token))]);
  if (!a || a.revoked_at || (a.expires_at && new Date(a.expires_at) < new Date())) { const e = new Error('Unknown, revoked or expired app token'); e.status = 401; e.code = 'unauthorized'; throw e; }
  if (origin && !a.origins.includes(origin)) throw forbidden(`Calls from ${origin} are not allowed for this app`);
  const n = (await db.one("select count(*)::int as n from app_calls where app_id=$1 and at > now() - interval '1 minute'", [a.id])).n;
  if (n >= a.rate_per_min) { const e = new Error('Too many calls for this app. Slow down.'); e.status = 429; e.code = 'rate_limited'; throw e; }
  await db.query('update apps set last_used_at=now() where id=$1', [a.id]);
  return a;
}
export async function logCall(app, action, ok) {
  await db.query('insert into app_calls(app_id, action, ok) values($1,$2,$3)', [app.id, action, ok]);
  if (Math.random() < 0.02) await db.query("delete from app_calls where at < now() - interval '1 day'");
}
export function needScope(app, scope) {
  if (!app.scopes.includes(scope)) throw forbidden(`This app was not given the ${scope} permission`);
}
/** The person who connected the app, used for read-only work done for it. */
export async function appActor(app) {
  const u = await db.one('select id, email, name from users where id=$1', [app.created_by]);
  const m = await db.one('select * from wallet_members where wallet_id=$1 and user_id=$2', [app.wallet_id, app.created_by]);
  if (!u || !m) throw forbidden('The person who connected this app is no longer in the wallet');
  return { user: { ...u, email: `app:${app.name} (for ${u.email})`, viaApp: app.id }, member: { ...m, user_id: u.id } };
}

// ---------------------------------------------------------------- approvals
export async function createApproval(app, action, summary, payload) {
  const id = uuid();
  await db.query('insert into app_approvals(id,app_id,wallet_id,action,summary,payload,expires_at) values($1,$2,$3,$4,$5,$6::jsonb,$7)',
    [id, app.id, app.wallet_id, action, clean(summary, 400).text, j(payload), new Date(Date.now() + 30 * 60000)]);
  await audit({ walletId: app.wallet_id, actor: `app:${app.name}`, action: 'app.approval_requested', target: id, detail: { action } });
  await notifyApp(app, 'APPROVAL_REQUESTED', { approval: id, action });
  return { id, status: 'pending', expiresAt: new Date(Date.now() + 30 * 60000).toISOString(), approveAt: `${config.origin}/#/apps` };
}
const shapeApproval = (r) => ({ id: r.id, appId: r.app_id, action: r.action, summary: r.summary, status: r.status, result: r.result, createdAt: r.created_at, expiresAt: r.expires_at, decidedAt: r.decided_at });
export async function getApproval(app, id) {
  await db.query("update app_approvals set status='expired' where status='pending' and expires_at < now()");
  const r = await db.one('select * from app_approvals where id=$1 and app_id=$2', [id, app.id]);
  if (!r) throw notFound('Approval not found');
  return shapeApproval(r);
}
export async function listApprovals(walletId) {
  await db.query("update app_approvals set status='expired' where status='pending' and expires_at < now()");
  const rows = await db.query('select a.*, p.name as app_name, p.kind as app_kind from app_approvals a join apps p on p.id=a.app_id where a.wallet_id=$1 order by a.created_at desc limit 50', [walletId]);
  return rows.map((r) => ({ ...shapeApproval(r), appName: r.app_name, appKind: r.app_kind, request: r.action === 'share' ? { request: r.payload.request, selections: r.payload.selections, consent: r.payload.consent } : null }));
}

/** A person approves (with step-up) or rejects what an app prepared. run(payload) does the action as that person. */
export async function decide(wallet, user, id, approve, run) {
  const r = await db.one("select a.*, p.name as app_name from app_approvals a join apps p on p.id=a.app_id where a.id=$1 and a.wallet_id=$2", [id, wallet.id]);
  if (!r) throw notFound('Approval not found');
  if (r.status !== 'pending' || new Date(r.expires_at) < new Date()) throw bad(`This request is ${r.status === 'pending' ? 'expired' : r.status}`, 'not_pending');
  if (!approve) {
    await db.query("update app_approvals set status='rejected', decided_at=now(), decided_by=$2 where id=$1", [id, user.id]);
    await audit({ walletId: wallet.id, actor: user.email, action: 'app.approval_rejected', target: id });
    await notifyApp({ id: r.app_id, wallet_id: wallet.id }, 'APPROVAL_DECIDED', { approval: id, status: 'rejected' });
    return { status: 'rejected' };
  }
  await requireStepUp(user, [`Approving what “${r.app_name}” prepared: ${r.summary}`]);
  let result; let status = 'approved';
  try { result = await run(r.payload); } catch (e) { status = 'failed'; result = { error: e.message }; }
  await db.query('update app_approvals set status=$2, result=$3::jsonb, decided_at=now(), decided_by=$4 where id=$1', [id, status, j(result), user.id]);
  await audit({ walletId: wallet.id, actor: user.email, action: `app.approval_${status}`, target: id });
  await notifyApp({ id: r.app_id, wallet_id: wallet.id }, 'APPROVAL_DECIDED', { approval: id, status });
  if (status === 'failed') throw bad(result.error, 'approval_failed');
  return { status, result };
}

// ---------------------------------------------------------------- webhooks (signed: Ed25519 + ML-DSA-65)
/** Queue one BTN event (already signed by the wallet) for every connected app that listens. */
export async function enqueueEvent(walletId, row) {
  const apps = await db.query("select id from apps where wallet_id=$1 and webhook_url is not null and revoked_at is null and scopes @> '[\"events:read\"]'::jsonb", [walletId]);
  for (const a of apps) {
    await db.query('insert into webhook_deliveries(id,app_id,event,body) values($1,$2,$3,$4::jsonb)', [uuid(), a.id, row.payload.eventType, j({ type: row.payload.eventType, event: row.jws, ...(row.pq ? { event_pq: row.pq } : {}) })]);
  }
  if (apps.length) setTimeout(() => deliverWebhooks().catch(() => {}), 50).unref?.();
}
/** App-specific notices (approvals), signed by the wallet in the same hybrid way. */
async function notifyApp(app, type, data) {
  const a = await db.one('select * from apps where id=$1', [app.id]);
  if (!a?.webhook_url || a.revoked_at) return;
  const w = await db.one('select did from wallets where id=$1', [a.wallet_id]);
  const { jwt, pq } = await hybridSignJwt(w.did, { typ: 'btn-webhook+jwt' }, { iss: w.did, aud: a.id, iat: Math.floor(Date.now() / 1000), jti: uuid(), type, data });
  await db.query('insert into webhook_deliveries(id,app_id,event,body) values($1,$2,$3,$4::jsonb)', [uuid(), a.id, type, j({ type, notice: jwt, ...(pq ? { notice_pq: pq } : {}) })]);
  setTimeout(() => deliverWebhooks().catch(() => {}), 50).unref?.();
}
let running = null;
export function deliverWebhooks() {
  running ||= (async () => {
    try {
      const rows = await db.query("select d.*, a.webhook_url from webhook_deliveries d join apps a on a.id=d.app_id where d.status in ('pending','failed') and d.attempts < 8 and a.revoked_at is null order by d.created_at limit 50");
      for (const d of rows) {
        try {
          const r = await httpRequest(d.webhook_url, { method: 'POST', body: d.body, headers: { 'btn-webhook-id': d.id, 'btn-webhook-event': d.event }, timeoutMs: 8000 });
          if (r.status >= 300) throw new Error(`answered ${r.status}`);
          await db.query("update webhook_deliveries set status='delivered', attempts=attempts+1, delivered_at=now(), last_error=null where id=$1", [d.id]);
        } catch (e) {
          await db.query("update webhook_deliveries set status='failed', attempts=attempts+1, last_error=$2 where id=$1", [d.id, e.message.slice(0, 200)]);
        }
      }
      return rows.length;
    } finally { running = null; }
  })();
  return running;
}
export async function recentDeliveries(walletId) {
  return db.query('select d.id, d.app_id, d.event, d.status, d.attempts, d.last_error, d.created_at, d.delivered_at from webhook_deliveries d join apps a on a.id=d.app_id where a.wallet_id=$1 order by d.created_at desc limit 30', [walletId]);
}
