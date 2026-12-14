import express from 'express';
import { wrap, bad } from '../lib/util.js';
import { db } from '../db.js';
import { config } from '../config.js';
import { requireAdmin } from '../middleware.js';
import { upsertType } from '../services/credentialTypes.js';
import { addTrust, setTrustStatus, removeTrust } from '../services/trust.js';
import { audit, verifyAuditChain } from '../services/audit.js';
import { refreshAll } from '../services/vault.js';
import * as issuer from '../services/issuer.js';
import * as verifier from '../services/verifier.js';
import * as untp from '../services/untp.js';
import * as tp from '../services/trustProtocols.js';
import { deliver, deliverAll, listActorEvents } from '../services/btnEvents.js';
import { stats as registryStats } from '../services/btnRegistry.js';
import * as reg from '../services/btnRegistry.js';
import * as sec from '../services/security.js';
import * as ident from '../services/identification.js';

export const router = express.Router();
router.use('/admin', requireAdmin);
router.use('/issuer', requireAdmin);
router.use('/verifier', requireAdmin);

// ---------------- platform administration ----------------
router.get('/admin/overview', wrap(async (_req, res) => {
  const n = async (t) => (await db.one(`select count(*)::int as n from ${t}`)).n;
  res.json({ users: await n('users'), wallets: await n('wallets'), credentials: await n('credentials'), consents: await n('consents'), auditRows: await n('audit_log'), database: db.kind, publicUrl: config.publicUrl, didBase: config.didBase });
}));
router.get('/admin/users', wrap(async (_req, res) => res.json({ users: await db.query('select id,email,name,role,created_at from users order by created_at') })));
router.get('/admin/audit', wrap(async (_req, res) => res.json({ events: await db.query('select ts, wallet_id, actor, action, target, detail from audit_log order by id desc limit 300') })));
router.get('/admin/audit/verify', wrap(async (_req, res) => res.json(await verifyAuditChain())));
router.get('/admin/security', wrap(async (_req, res) => res.json({ readiness: sec.readiness(), checkpoint: await reg.latestCheckpoint() })));
// which post-quantum standards BTN covers (NIST, CNSA 2.0, EU, BSI, ANSSI, NCSC, Canada, Australia, India, Japan, Korea, China, IETF), with gaps and a profile self-check
router.get('/admin/security/standards', wrap(async (_req, res) => res.json(sec.standards())));
router.get('/admin/security/cbom', wrap(async (_req, res) => res.set('content-disposition', 'attachment; filename="btn-open-wallet.cbom.json"').json(await sec.cbom())));
router.post('/admin/registry/checkpoint', wrap(async (_req, res) => {
  await deliverAll();
  const cp = await reg.createCheckpoint({ force: true });
  if (!cp) throw bad('The registry has no events yet, so there is nothing to sign', 'no_events');
  res.status(201).json(cp);
}));
router.get('/admin/registry/checkpoint/verify', wrap(async (_req, res) => res.json(await reg.verifyCheckpoint())));
router.post('/admin/status-refresh', wrap(async (_req, res) => res.json({ checked: await refreshAll() })));

router.post('/admin/credential-types', wrap(async (req, res) => {
  const t = await upsertType(req.body || {});
  await audit({ actor: req.user.email, action: 'type.registered', target: t.type });
  res.status(201).json({ type: t });
}));
router.post('/admin/trust', wrap(async (req, res) => {
  const { issuerDid, issuerName, credentialType, note } = req.body || {};
  if (!issuerDid?.startsWith('did:web:') || !issuerName || !credentialType) throw bad('Give the issuer DID (did:web:...), name and credential type', 'bad_trust');
  await addTrust({ issuerDid, issuerName, credentialType, note });
  await audit({ actor: req.user.email, action: 'trust.added', target: issuerDid, detail: { credentialType } });
  res.status(201).json({ ok: true });
}));
router.patch('/admin/trust/:id', wrap(async (req, res) => {
  if (!['active', 'suspended', 'revoked'].includes(req.body?.status)) throw bad('Status must be active, suspended or revoked', 'bad_status');
  await setTrustStatus(req.params.id, req.body.status);
  await audit({ actor: req.user.email, action: 'trust.status', target: req.params.id, detail: { status: req.body.status } });
  res.json({ ok: true });
}));
router.delete('/admin/trust/:id', wrap(async (req, res) => { await removeTrust(req.params.id); await audit({ actor: req.user.email, action: 'trust.removed', target: req.params.id }); res.json({ ok: true }); }));

// ---------------- issuer test kit ----------------
const kitGuard = (flag, name) => (_req, _res, next) => (flag ? next() : next(Object.assign(new Error(`The ${name} test kit is switched off on this deployment`), { status: 404, code: 'kit_off' })));
router.use('/issuer', kitGuard(config.enableIssuerKit, 'issuer'));
router.use('/verifier', kitGuard(config.enableVerifierKit, 'verifier'));

router.get('/issuer/issuers', wrap(async (_req, res) => res.json({ issuers: (await issuer.listIssuers()).map((i) => ({ ...i, base: issuer.issuerBase(i.slug) })) })));
router.post('/issuer/issuers', wrap(async (req, res) => res.status(201).json({ issuer: await issuer.createIssuer(req.body || {}, req.user.email) })));
router.get('/issuer/issuers/:id/credentials', wrap(async (req, res) => res.json({ credentials: await issuer.listIssued(req.params.id) })));
router.post('/issuer/issuers/:id/untp/dte', wrap(async (req, res) => res.status(201).json(await untp.publishShipmentEvent(req.params.id, req.body || {}))));
router.post('/trust/federation/verify', wrap(async (req, res) => res.json(await tp.verifyTrustChain(String(req.body?.entityId || '')))));
router.post('/trust/linked-domain', wrap(async (req, res) => res.json(await tp.checkLinkedDomain(String(req.body?.did || '')))));
router.post('/issuer/issuers/:id/offers', wrap(async (req, res) => res.status(201).json(await issuer.createOffer(req.params.id, req.body || {}, req.user.email))));
router.post('/issuer/issuers/:id/credentials/:cid/revoke', wrap(async (req, res) => { await issuer.revokeIssued(req.params.id, req.params.cid, req.body?.reason, req.user.email); res.json({ ok: true }); }));
router.post('/issuer/issuers/:id/credentials/:cid/suspend', wrap(async (req, res) => { await issuer.suspendIssued(req.params.id, req.params.cid, true, req.user.email); res.json({ ok: true }); }));
router.post('/issuer/issuers/:id/credentials/:cid/reinstate', wrap(async (req, res) => { await issuer.suspendIssued(req.params.id, req.params.cid, false, req.user.email); res.json({ ok: true }); }));

// ---------------- BTN registry (administration view) ----------------
router.post('/admin/btn/flush', wrap(async (_req, res) => res.json(await deliverAll())));
router.get('/admin/btn/stats', wrap(async (_req, res) => {
  const outbox = await db.query('select delivery, count(*)::int as n from btn_events group by delivery');
  res.json({ outbox, registry: config.enableBtnRegistry ? await registryStats() : null, registryUrl: config.btnRegistryUrl, eventsOn: config.btnEvents });
}));

// ---------------- verifier test kit ----------------
// W3C Digital Credentials API: the verifier page passes the browser wallet's answer here
router.post('/verifier/requests/:id/dc-api', wrap(async (req, res) => res.json(await verifier.receiveResponse(req.params.id, { ...(typeof req.body?.data === 'object' ? req.body.data : req.body || {}), __dcApiOrigin: config.origin }))));
router.get('/verifier/requests/:id/dc-api-request', wrap(async (req, res) => res.json({ protocol: 'openid4vp-v1-signed', data: { request: await verifier.requestObject(req.params.id, { dcApi: true }) } })));
router.post('/verifier/requests/:id/decision', wrap(async (req, res) => res.json(await verifier.recordDecision(req.params.id, req.body?.decision, req.user.email))));
router.get('/verifier/requests/:id/consent-status', wrap(async (req, res) => res.json(await verifier.checkConsentStatus(req.params.id))));
router.post('/verifier/requests/:id/send-to-wallet', wrap(async (req, res) => res.json(await verifier.sendToWallet(req.params.id, req.body?.walletDid))));
router.get('/verifier/verifiers/:id/events', wrap(async (req, res) => {
  const v = await db.one('select did from verifiers where id=$1', [req.params.id]);
  res.json({ events: v ? await listActorEvents(v.did, { limit: 100 }) : [] });
}));
router.get('/verifier/verifiers', wrap(async (_req, res) => res.json({ verifiers: await verifier.listVerifiers() })));
router.post('/verifier/verifiers', wrap(async (req, res) => res.status(201).json({ verifier: await verifier.createVerifier(req.body || {}, req.user.email) })));
router.post('/verifier/verifiers/:id/requests', wrap(async (req, res) => res.status(201).json(await verifier.createRequest(req.params.id, req.body || {}))));
router.get('/verifier/verifiers/:id/requests', wrap(async (req, res) => res.json({ requests: await verifier.listRequests(req.params.id) })));
router.get('/verifier/requests/:id', wrap(async (req, res) => {
  const r = await verifier.getRequest(req.params.id);
  if (!r) throw bad('Request not found', 'not_found');
  res.json({ request: { id: r.id, purpose: r.purpose, status: r.status, createdAt: r.created_at, expiresAt: r.expires_at, query: r.query, result: r.result } });
}));

// ---------------- relying party registrar (ETSI TS 119 475 registration certificates) ----------------
router.get('/admin/registrar', wrap(async (_req, res) => res.json({ registrations: await ident.listRegistrations() })));
router.post('/admin/registrar', wrap(async (req, res) => res.status(201).json(await ident.registerRelyingParty(req.body || {}, req.user?.email || 'admin'))));
router.post('/admin/registrar/:id/revoke', wrap(async (req, res) => res.json(await ident.revokeRegistration(req.params.id, req.user?.email || 'admin'))));
