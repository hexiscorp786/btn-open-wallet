import express from 'express';
import * as lab from '../services/interopLab.js';
import * as pk from '../services/passkeys.js';
import * as apps from '../services/apps.js';
import { requireStepUp, recordStepUp, steppedUp, hasPasskey } from '../services/stepup.js';
import { checkPassword } from '../lib/crypto.js';
import QRCode from 'qrcode';
import { wrap, bad, forbidden } from '../lib/util.js';
import { config } from '../config.js';
import { db } from '../db.js';
import { requireUser, walletAccess, issueSession } from '../middleware.js';
import * as acc from '../services/accounts.js';
import * as vault from '../services/vault.js';
import * as pres from '../services/presentations.js';
import * as xch from '../services/exchange.js';
import * as proofs from '../services/proofs.js';
import { listWalletEvents, verifyOutboxChain, deliver, deliverAll } from '../services/btnEvents.js';
import { EVENT_TYPES, CATEGORIES } from '../services/btnEventTypes.js';
import { CONSENT_TYPES, PURPOSE_CODES } from '../services/consent.js';
import { listTypes } from '../services/credentialTypes.js';
import { listTrust } from '../services/trust.js';
import { audit } from '../services/audit.js';
import * as auto from '../services/automation.js';
import * as dir from '../services/directory.js';
import * as dlv from '../services/delivery.js';
import * as wb from '../services/webuild.js';
import { selfAttest } from '../services/selfIssued.js';
import { walletUnitAttestation } from '../services/walletProvider.js';

export const router = express.Router();
const stepUp = (why) => wrap(async (req, _res, next) => { await requireStepUp(req.user, [why]); next(); });


// ---------------- sign in / sign up ----------------
router.post('/auth/register', wrap(async (req, res) => {
  if (!config.allowSignup) throw forbidden('Self-registration is switched off on this deployment');
  const { email, name, password, entityName, iec } = req.body || {};
  const user = await acc.createUser({ email, name, password });
  const wallet = await acc.createWallet({ ...user, email: user.email }, { name: entityName || `${name}'s entity`, iec: iec ? String(iec).toUpperCase() : undefined });
  const full = await db.one('select * from users where id=$1', [user.id]);
  issueSession(res, full);
  await recordStepUp(user.id, 'password');
  res.status(201).json({ user, wallet });
}));

router.post('/auth/login', wrap(async (req, res) => {
  const u = await acc.login(req.body?.email, req.body?.password);
  issueSession(res, u);
  await recordStepUp(u.id, 'password'); // a fresh sign-in counts, unless the person has a passkey (then only the passkey does)
  res.json({ user: { id: u.id, email: u.email, name: u.name, role: u.role } });
}));
router.post('/auth/logout', (req, res) => { res.clearCookie('el_session', { path: '/' }); res.json({ ok: true }); });

router.get('/auth/me', wrap(async (req, res) => {
  if (!req.user) return res.json({ user: null, config: publicConfig() });
  const wallets = await acc.listWalletsFor(req.user.id);
  res.json({ user: { id: req.user.id, email: req.user.email, name: req.user.name, role: req.user.role }, wallets, config: publicConfig() });
}));
const publicConfig = () => ({ publicUrl: config.publicUrl, issuerKit: config.enableIssuerKit, verifierKit: config.enableVerifierKit, signup: config.allowSignup, didBase: config.didBase, demo: config.seedDemo });

router.post('/auth/password', requireUser, wrap(async (req, res) => {
  await acc.changePassword(req.user.id, req.body?.current, req.body?.next);
  res.clearCookie('el_session', { path: '/' });
  res.json({ ok: true, message: 'Password changed. Please sign in again.' });
}));

// ---------------- passkeys and "confirm it is you" (step-up) ----------------
router.get('/auth/security', requireUser, wrap(async (req, res) => res.json({ passkeys: await pk.listPasskeys(req.user.id), stepUp: await steppedUp(req.user.id), mode: config.stepUpMode, minutes: config.stepUpMinutes })));
router.post('/auth/passkeys/options', requireUser, wrap(async (req, res) => res.json(await pk.registrationOptions(req.user))));
router.post('/auth/passkeys', requireUser, wrap(async (req, res) => {
  if (await hasPasskey(req.user.id)) await requireStepUp(req.user, ['Adding another passkey']);
  res.status(201).json(await pk.registerPasskey(req.user, req.body?.response, req.body?.name));
}));
router.delete('/auth/passkeys/:id', requireUser, wrap(async (req, res) => { await requireStepUp(req.user, ['Removing a passkey']); await pk.removePasskey(req.user, req.params.id); res.json({ ok: true }); }));
router.post('/auth/step-up/options', requireUser, wrap(async (req, res) => res.json(await pk.authenticationOptions(req.user))));
router.post('/auth/step-up', requireUser, wrap(async (req, res) => {
  if (req.body?.response) { await pk.authenticate(req.user, req.body.response); return res.json({ ok: true, method: 'passkey' }); }
  if (await hasPasskey(req.user.id)) throw bad('Use your passkey to confirm', 'passkey_required');
  const u = await db.one('select * from users where id=$1', [req.user.id]);
  if (!checkPassword(String(req.body?.password || ''), u.password_hash)) { await acc.login(u.email, '__wrong__').catch(() => {}); throw bad('Password is incorrect', 'bad_password'); }
  await recordStepUp(req.user.id, 'password');
  res.json({ ok: true, method: 'password' });
}));
// passwordless sign-in with a passkey
router.post('/auth/passkey-login/options', wrap(async (_req, res) => res.json(await pk.authenticationOptions(null))));
router.post('/auth/passkey-login', wrap(async (req, res) => {
  const { userId } = await pk.authenticate(null, req.body?.response);
  const u = await db.one('select * from users where id=$1', [userId]);
  issueSession(res, u);
  await audit({ actor: u.email, action: 'login.passkey' });
  res.json({ user: { id: u.id, email: u.email, name: u.name, role: u.role } });
}));

// extra wallet for an existing user (a person may act for more than one entity)
router.post('/wallets', requireUser, wrap(async (req, res) => {
  const w = await acc.createWallet(req.user, { name: req.body?.name, iec: req.body?.iec ? String(req.body.iec).toUpperCase() : undefined });
  res.status(201).json({ wallet: w });
}));

// ---------------- reference data ----------------
router.get('/credential-types', requireUser, wrap(async (_req, res) => res.json({ types: await listTypes() })));
router.get('/consent-options', requireUser, (_req, res) => res.json({ consentTypes: CONSENT_TYPES, purposeCodes: PURPOSE_CODES }));
router.get('/btn-event-types', requireUser, (_req, res) => res.json({ categories: CATEGORIES, types: EVENT_TYPES }));
router.get('/trust', requireUser, wrap(async (_req, res) => res.json({ entries: await listTrust(), external: config.trustRegistryUrl || null })));
// Interop Lab: profiles, and read-only checks of another issuer or verifier
router.get('/interop', requireUser, (_req, res) => res.json(lab.overview()));
router.post('/interop/check-issuer', requireUser, wrap(async (req, res) => res.json(await lab.checkIssuer(req.body?.issuer))));
router.post('/interop/check-request', requireUser, wrap(async (req, res) => res.json(await lab.checkRequest(req.body?.request))));
router.get('/qr', requireUser, wrap(async (req, res) => {
  const text = String(req.query.text || '');
  if (!text || text.length > 2000) throw bad('Nothing to encode', 'bad_qr');
  res.json({ dataUrl: await QRCode.toDataURL(text, { margin: 1, width: 260 }) });
}));

// ---------------- one wallet ----------------
const w = express.Router({ mergeParams: true });
router.use('/wallets/:wid', w);

w.get('/', walletAccess(), wrap(async (req, res) => {
  const members = await acc.listMembers(req.wallet.id);
  const unread = await db.one('select count(*)::int as n from notifications where wallet_id=$1 and read_at is null', [req.wallet.id]);
  res.json({ wallet: req.wallet, role: req.member.role, members, unread: unread.n });
}));
w.post('/members', walletAccess('owner'), stepUp('Adding a person who can act for the entity'), wrap(async (req, res) => res.status(201).json(await acc.addMember(req.wallet.id, req.user, req.body || {}))));
w.delete('/members/:uid', walletAccess('owner'), stepUp('Removing a person from the entity'), wrap(async (req, res) => { await acc.removeMember(req.wallet.id, req.user, req.params.uid); res.json({ ok: true }); }));

// credentials
w.get('/credentials', walletAccess(), wrap(async (req, res) =>
  res.json({ credentials: await vault.listCredentials(req.wallet.id, { type: req.query.type, includeHistory: req.query.history === '1' }) })));
w.get('/credentials/:id', walletAccess(), wrap(async (req, res) => res.json({ credential: await vault.getCredential(req.wallet.id, req.params.id) })));
w.post('/credentials/:id/refresh', walletAccess(), wrap(async (req, res) => {
  await vault.getCredential(req.wallet.id, req.params.id);
  await vault.refreshStatus(req.params.id, { actor: req.user.email });
  res.json({ credential: await vault.getCredential(req.wallet.id, req.params.id) });
}));
w.get('/credentials/:id/export', walletAccess('owner'), wrap(async (req, res) => {
  const c = await vault.getCredential(req.wallet.id, req.params.id, { withRaw: true });
  await audit({ walletId: req.wallet.id, actor: req.user.email, action: 'credential.exported', target: req.params.id });
  res.json({ format: c.format, credential: c.raw });
}));
w.delete('/credentials/:id', walletAccess('owner'), stepUp('Removing a credential from the wallet'), wrap(async (req, res) => { await vault.deleteCredential(req.wallet, req.user, req.params.id); res.json({ ok: true }); }));

w.post('/receive', walletAccess('owner', 'signer'), wrap(async (req, res) => {
  const c = await vault.receiveFromOffer(req.wallet, req.user, req.member, req.body?.offer, { signerUserId: req.body?.signerUserId, txCode: req.body?.txCode, format: req.body?.format, copies: req.body?.copies, flow: req.body?.flow });
  if (c?.pending) return res.status(202).json(c);
  res.status(201).json({ credential: c });
}));
w.post('/import', walletAccess('owner'), wrap(async (req, res) => {
  const results = await vault.importMany(req.wallet, req.user, typeof req.body?.credential === 'object' ? JSON.stringify(req.body.credential) : String(req.body?.credential || ''));
  res.status(results.some((r) => r.ok) ? 201 : 400).json({ results, credential: results.find((r) => r.ok)?.credential || null });
}));

// presenting (OpenID4VP style)
w.post('/presentations/resolve', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await pres.resolveRequest(req.wallet, req.member, req.body?.request))));
w.post('/presentations/approve-login', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await pres.approveLogin(req.wallet, req.user, req.member, req.body || {}))));
w.post('/presentations/approve', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await pres.approvePresentation(req.wallet, req.user, req.member, req.body || {}))));
w.post('/presentations/decline', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await pres.declinePresentation(req.wallet, req.user, req.body?.request))));

// wallet-to-wallet: ask another wallet for credentials, and move a credential to another wallet
w.post('/exchange/requests', walletAccess('owner', 'signer'), wrap(async (req, res) => res.status(201).json(await xch.createPeerRequest(req.wallet, req.user, req.body || {}))));
w.get('/exchange/requests', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json({ requests: await xch.listPeerRequests(req.wallet.id) })));
w.get('/exchange/requests/:id', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json({ request: await xch.getPeerRequest(req.wallet.id, req.params.id) })));
w.delete('/exchange/requests/:id', walletAccess('owner', 'signer'), wrap(async (req, res) => { await xch.closePeerRequest(req.wallet, req.user, req.params.id); res.json({ ok: true }); }));
// connected apps and AI agents (scoped tokens; a person approves what they prepare)
w.get('/apps', walletAccess('owner'), wrap(async (req, res) => res.json({ apps: await apps.listApps(req.wallet.id), scopes: apps.SCOPES, approvals: await apps.listApprovals(req.wallet.id), deliveries: await apps.recentDeliveries(req.wallet.id) })));
w.post('/apps', walletAccess('owner'), wrap(async (req, res) => res.status(201).json(await apps.createApp(req.wallet, req.user, req.body || {}))));
w.post('/apps/:id/revoke', walletAccess('owner'), wrap(async (req, res) => { await apps.revokeApp(req.wallet, req.user, req.params.id); res.json({ ok: true }); }));
w.get('/approvals', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json({ approvals: await apps.listApprovals(req.wallet.id) })));
w.post('/approvals/:id', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await apps.decide(req.wallet, req.user, req.params.id, req.body?.decision === 'approve',
  (p) => pres.approvePresentation(req.wallet, req.user, req.member, { request: p.request, selections: p.selections, consent: p.consent || undefined })))));
w.post('/credentials/:id/move', walletAccess('owner', 'signer'), stepUp('Moving a credential to another wallet'), wrap(async (req, res) => res.json(await xch.moveCredential(req.wallet, req.user, req.member, req.params.id, req.body || {}))));

// ---------------- business-wallet features borrowed from WE BUILD ----------------
// credential offers pushed to this wallet, the offer endpoint settings, and automatic rules
w.get('/offers', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json({ offers: await auto.listOfferInbox(req.wallet.id), endpoint: { url: `${config.origin}/wallets/${req.wallet.id}/credential_offer`, ...(await auto.endpointSettings(req.wallet.id)) } })));
w.post('/offers/:id/accept', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await auto.acceptPushedOffer(req.wallet, req.user, req.member, req.params.id, req.body || {}))));
w.post('/offers/:id/decline', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await auto.declinePushedOffer(req.wallet, req.user, req.params.id))));
w.post('/endpoint', walletAccess('owner'), stepUp('Changing who may send credentials to this wallet'), wrap(async (req, res) => res.json(await auto.setEndpointSettings(req.wallet, req.user, req.body || {}))));
w.get('/rules', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await auto.listRules(req.wallet.id))));
w.post('/rules/receive', walletAccess('owner'), stepUp('Accepting credentials automatically'), wrap(async (req, res) => res.status(201).json(await auto.addReceiveRule(req.wallet, req.user, req.body || {}))));
w.post('/rules/share', walletAccess('owner'), stepUp('Sharing credentials automatically'), wrap(async (req, res) => res.status(201).json(await auto.addShareRule(req.wallet, req.user, req.member, req.body || {}))));
w.delete('/rules/:id', walletAccess('owner'), wrap(async (req, res) => res.json(await auto.removeRule(req.wallet, req.user, req.params.id))));
// BTN Directory: list proven identifiers, look others up
w.get('/directory', walletAccess(), wrap(async (req, res) => res.json({ entries: await dir.listEntries(req.wallet.id), provable: await dir.provableIdentifiers(req.wallet.id), schemes: dir.directoryMetadata().schemes })));
w.post('/directory', walletAccess('owner'), wrap(async (req, res) => res.status(201).json(await dir.publish(req.wallet, req.user, req.body || {}))));
w.delete('/directory/:id', walletAccess('owner'), wrap(async (req, res) => res.json(await dir.removeEntry(req.wallet, req.user, req.params.id))));
w.get('/directory/lookup', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await dir.lookup({ scheme: req.query.scheme, identifier: req.query.identifier, requester_proof: await dir.requesterProof(req.wallet) }, { ip: req.ip }))));
// registered delivery of business documents
w.get('/deliveries', walletAccess(), wrap(async (req, res) => res.json({ deliveries: await dlv.listDeliveries(req.wallet.id) })));
w.post('/deliveries', walletAccess('owner', 'signer'), express.json({ limit: '8mb' }), wrap(async (req, res) => res.status(201).json(await dlv.sendDocument(req.wallet, req.user, req.member, req.body || {}))));
w.get('/deliveries/:id', walletAccess(), wrap(async (req, res) => res.json({ delivery: await dlv.getDelivery(req.wallet.id, req.params.id) })));
w.get('/deliveries/:id/document', walletAccess(), wrap(async (req, res) => {
  const d = await dlv.documentContent(req.wallet.id, req.params.id);
  res.set('content-disposition', `attachment; filename="${d.filename.replace(/"/g, '')}"`).set('x-content-type-options', 'nosniff').type('application/octet-stream').send(d.bytes);
}));
w.post('/deliveries/:id/accept', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await dlv.decide(req.wallet, req.user, req.params.id, { accept: true }))));
w.post('/deliveries/:id/reject', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await dlv.decide(req.wallet, req.user, req.params.id, { accept: false, reason: req.body?.reason }))));
// eInvoice attestation integrity rules (IR-EI-01..09) on a held attestation, optionally with the invoice file
w.post('/credentials/:id/einvoice-check', walletAccess(), express.json({ limit: '8mb' }), wrap(async (req, res) => {
  const c = await vault.getCredential(req.wallet.id, req.params.id);
  if (c.type !== 'EInvoiceAttestation') throw bad('Only an eInvoice attestation can be checked against the eInvoice rules', 'wrong_type');
  const doc = req.body?.contentBase64 ? Buffer.from(String(req.body.contentBase64), 'base64') : null;
  res.json(await wb.einvoiceChecks({ subject: c.claims, document: doc, receiver: await wb.walletIdentifiers(req.wallet.id), baseOk: c.status === 'valid', walletId: req.wallet.id, jti: c.jti }));
}));
// self-issued attestations and the business wallet unit attestation
w.post('/self-attestations', walletAccess('owner'), wrap(async (req, res) => res.status(201).json(await selfAttest(req.wallet, req.user, req.member, req.body || {}))));
w.get('/wallet-unit-attestation', walletAccess('owner'), wrap(async (req, res) => res.json({ attestation: await walletUnitAttestation(req.wallet, { nonce: req.query.nonce ? String(req.query.nonce) : null }) })));

// consent
w.get('/consents', walletAccess(), wrap(async (req, res) => res.json({ consents: await pres.listConsents(req.wallet.id) })));
w.get('/consents/:id', walletAccess(), wrap(async (req, res) => res.json({ consent: await pres.getConsent(req.wallet.id, req.params.id) })));
w.post('/consents/:id/revoke', walletAccess('owner', 'signer'), wrap(async (req, res) => { await pres.revokeConsent(req.wallet, req.user, req.params.id); res.json({ ok: true }); }));

// credentials the issuer is still preparing (deferred issuance)
w.get('/pending', walletAccess(), wrap(async (req, res) => res.json({ pending: await vault.listPending(req.wallet.id) })));
w.post('/pending/collect', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json(await vault.collectDeferred(req.wallet.id))));

// requests pushed into the wallet's inbox by verifiers
w.get('/inbox', walletAccess('owner', 'signer'), wrap(async (req, res) => res.json({ requests: await pres.listInbox(req.wallet.id) })));

// proofs the holder creates (Verifiable Presentations made without being asked)
w.post('/proofs', walletAccess('owner', 'signer'), wrap(async (req, res) => res.status(201).json(await proofs.createProof(req.wallet, req.user, req.member, req.body || {}))));
w.get('/proofs', walletAccess(), wrap(async (req, res) => res.json({ proofs: await proofs.listProofs(req.wallet.id) })));
w.post('/proofs/:id/revoke', walletAccess('owner', 'signer'), wrap(async (req, res) => { await proofs.revokeProof(req.wallet, req.user, req.params.id); res.json({ ok: true }); }));

// BTN events this wallet signed and sent to the BTN registry
w.get('/btn-events', walletAccess(), wrap(async (req, res) => res.json({ events: await listWalletEvents(req.wallet.id), chain: await verifyOutboxChain(req.wallet.did), registryUrl: config.btnRegistryUrl, eventsOn: config.btnEvents })));
w.post('/btn-events/sync', walletAccess('owner'), wrap(async (_req, res) => res.json(await deliverAll())));

// notifications and audit
w.get('/notifications', walletAccess(), wrap(async (req, res) => res.json({ notifications: await vault.listNotifications(req.wallet.id) })));
w.post('/notifications/read', walletAccess(), wrap(async (req, res) => { await vault.markRead(req.wallet.id); res.json({ ok: true }); }));
w.get('/audit', walletAccess('owner'), wrap(async (req, res) => {
  const rows = await db.query('select ts, actor, action, target, detail from audit_log where wallet_id=$1 order by id desc limit 300', [req.wallet.id]);
  res.json({ events: rows });
}));
