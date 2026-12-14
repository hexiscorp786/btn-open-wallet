import express from 'express';
import QRCode from 'qrcode';
import { wrap, notFound, bad } from '../lib/util.js';
import { config } from '../config.js';
import { walletDidDoc, memberDidDoc } from '../services/accounts.js';
import * as issuer from '../services/issuer.js';
import * as verifier from '../services/verifier.js';
import * as xch from '../services/exchange.js';
import * as pres from '../services/presentations.js';
import * as proofs from '../services/proofs.js';
import * as reg from '../services/btnRegistry.js';
import { providerDidDoc } from '../services/walletProvider.js';
import { fullDidDocument } from '../lib/keystore.js';
import * as tp from '../services/trustProtocols.js';
import * as untp from '../services/untp.js';
import { EVENT_TYPES, CATEGORIES } from '../services/btnEventTypes.js';
import * as vcapi from '../services/vcApi.js';
import { BTN_CONTEXT } from '../lib/contexts.js';
import * as auto from '../services/automation.js';
import * as dir from '../services/directory.js';
import * as dlv from '../services/delivery.js';
import * as wb from '../services/webuild.js';
import * as ident from '../services/identification.js';
import * as lab from '../services/interopLab.js';
import * as sec from '../services/security.js';
import { getType } from '../services/credentialTypes.js';
import { toGeneralJws } from '../lib/pq.js';



// Public, unauthenticated endpoints that other wallets, issuers and verifiers talk to.
// DID documents, OpenID4VCI issuance, status lists, OpenID4VP presentation.
export const router = express.Router();
const json = (res, body) => (body ? res.json(body) : Promise.reject(notFound()));
const open = (_req, res, next) => { res.set('access-control-allow-origin', '*'); next(); };
router.use(open);
// CORS preflight for browser apps calling the public protocol endpoints (VC API, verification, issuance)
router.use((req, res, next) => {
  if (req.method !== 'OPTIONS' || req.path.startsWith('/api/')) return next();
  res.set({ 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'content-type, authorization, dpop, oauth-client-attestation, oauth-client-attestation-pop', 'access-control-max-age': '600' });
  res.sendStatus(204);
});

router.get('/wallets/:id/did.json', wrap(async (req, res) => json(res, await walletDidDoc(req.params.id))));
router.get('/wallets/:id/users/:uid/did.json', wrap(async (req, res) => json(res, await memberDidDoc(req.params.id, req.params.uid))));

// ---- Trust: TRQP v2.0, OpenID Federation 1.0, DID Configuration ----
router.get('/trqp/metadata', (_req, res) => res.json(tp.trqpMetadata()));
router.post('/trqp/authorization', wrap(async (req, res) => res.json(await tp.trqpAuthorization(req.body))));
router.post('/trqp/recognition', wrap(async (req, res) => res.json(await tp.trqpRecognition(req.body))));
router.get('/trust-anchor/did.json', wrap(async (_req, res) => json(res, await fullDidDocument(tp.trustAnchorDid()))));
const es = (fn) => wrap(async (req, res) => res.type('application/entity-statement+jwt').send(await fn(req)));
router.get('/.well-known/openid-federation', es(() => tp.entityConfiguration(config.origin)));
router.get('/issuers/:slug/.well-known/openid-federation', es((req) => tp.entityConfiguration(`${config.origin}/issuers/${req.params.slug}`)));
router.get('/verifiers/:slug/.well-known/openid-federation', es((req) => tp.entityConfiguration(`${config.origin}/verifiers/${req.params.slug}`)));
router.get('/wallet-provider/.well-known/openid-federation', es(() => tp.entityConfiguration(`${config.origin}/wallet-provider`)));
router.get('/federation/fetch', es((req) => tp.subordinateStatement(String(req.query.sub || ''))));
router.get('/federation/list', wrap(async (req, res) => res.json(await tp.listSubordinates(req.query.entity_type))));
router.get('/federation/resolve', wrap(async (req, res) => res.type('application/resolve-response+jwt').send(await tp.resolveEntity(String(req.query.sub || ''), req.query.trust_anchor || config.origin))));
router.post('/federation/trust_mark_status', express.urlencoded({ extended: false }), wrap(async (req, res) => res.json(await tp.trustMarkStatus(req.body?.trust_mark))));
router.get('/.well-known/did-configuration.json', wrap(async (_req, res) => res.json(await tp.didConfiguration())));

// ---- UNTP: public documents and identity resolver ----
router.get('/untp/documents/:id', wrap(async (req, res) => res.type('application/vc+ld+json').json(await untp.getDocument(req.params.id))));
router.get('/idr/iec/:iec', wrap(async (req, res) => res.type('application/linkset+json').json(await untp.resolveIec(req.params.iec, req.query.linkType || null))));

// Wallet provider DID (signs wallet attestations)
router.get('/wallet-provider/did.json', wrap(async (_req, res) => json(res, await providerDidDoc())));

// OAuth redirect target for the authorization code flow (the wallet completes the flow server-side)
// ---------------- same-device links: other apps and websites open this wallet with an https link ----------------
// OpenID4VP wallet authorization endpoint and OpenID4VCI credential offer endpoint (wallet metadata), plus a public QR image.
// btn_origin: a website that opened the wallet in a pop-up (web SDK) and wants the outcome back by postMessage
const queryOf = (req) => {
  const u = new URL(req.originalUrl, config.origin);
  let back = u.searchParams.get('btn_origin') || '';
  try { back = back && new URL(back).origin === back && /^https?:/.test(back) ? back : ''; } catch { back = ''; }
  u.searchParams.delete('btn_origin');
  return { q: u.search.replace(/^\?/, ''), back: back ? `&return_origin=${encodeURIComponent(back)}` : '' };
};
router.get('/wallet/authorize', (req, res) => {
  const { q, back } = queryOf(req);
  if (!q) return res.redirect(302, '/#/present');
  res.redirect(302, `/#/present?request_uri=${encodeURIComponent(`openid4vp://?${q}`)}${back}`);
});
router.get('/wallet/credential_offer', (req, res) => {
  const { q, back } = queryOf(req);
  if (!q) return res.redirect(302, '/#/receive');
  res.redirect(302, `/#/receive?offer=${encodeURIComponent(`openid-credential-offer://?${q}`)}${back}`);
});
router.get('/wallet/metadata', (_req, res) => res.json(pres.walletMetadata()));
router.get('/.well-known/openid4vp-wallet', (_req, res) => res.json(pres.walletMetadata()));
router.get('/qr.svg', wrap(async (req, res) => {
  const text = String(req.query.text || '');
  if (!text || text.length > 2000) throw bad('Nothing to encode (at most 2000 characters)', 'bad_qr');
  res.type('image/svg+xml').set({ 'cache-control': 'public, max-age=300', 'cross-origin-resource-policy': 'cross-origin' }).send(await QRCode.toString(text, { type: 'svg', margin: 1 }));
}));

// ---------------- W3C VC API ----------------
router.get('/vc-api', (_req, res) => res.json(vcapi.discovery()));
router.post('/vc-api/credentials/verify', wrap(async (req, res) => res.json(await vcapi.verifyCredentialApi(req.body))));
router.post('/vc-api/presentations/verify', wrap(async (req, res) => res.json(await vcapi.verifyPresentationApi(req.body))));
router.post('/vc-api/credentials/issue', wrap(async (req, res) => { vcapi.requireToken(req); res.status(201).json(await vcapi.issueApi(req.body)); }));
router.post('/vc-api/credentials/status', wrap(async (req, res) => { vcapi.requireToken(req); res.json(await vcapi.statusApi(req.body)); }));

router.get('/wallet/callback', (_req, res) => res.type('text/plain').send('BTN Open Wallet: authorization received. You can close this window.'));

// Wallet inbox: a verifier pushes a signed request (advertised as service BTNWalletInbox in the wallet DID document).
// WE BUILD-style business wallet endpoints (public)
router.post('/wallets/:id/credential_offer', wrap(async (req, res) => res.status(202).json(await auto.receivePushedOffer(req.params.id, req.body || {}, req.headers))));
router.post('/wallets/:id/deliveries', express.json({ limit: '8mb' }), wrap(async (req, res) => res.status(201).json(await dlv.receiveDelivery(req.params.id, req.body || {}))));
router.post('/wallets/:id/deliveries/:did/evidence', wrap(async (req, res) => res.json(await dlv.receiveEvidence(req.params.id, req.params.did, req.body || {}))));
router.post('/erds/evidence/verify', wrap(async (req, res) => res.json(await dlv.checkEvidence(req.body || {}).catch((e) => ({ ok: false, error: e.message })))));
// which post-quantum algorithms this deployment signs, verifies and encrypts with (no secrets), so peers can choose
router.get('/.well-known/btn-crypto', (_req, res) => res.json(sec.cryptoCapabilities()));
router.get('/.well-known/btn-directory', (_req, res) => res.json(dir.directoryMetadata()));
router.post('/directory/lookup', wrap(async (req, res) => res.json(await dir.lookup(req.body || {}, { ip: req.ip }))));
router.get('/catalogue', wrap(async (_req, res) => res.json(await wb.catalogue())));
router.get('/catalogue/schemes/:type/schema', wrap(async (req, res) => { const t = await getType(req.params.type); if (!t) return res.status(404).json({ error: 'not_found' }); res.type('application/schema+json').json({ $schema: 'https://json-schema.org/draft/2020-12/schema', title: t.display_name, ...t.subject_schema }); }));
router.get('/trust/lote.json', wrap(async (_req, res) => res.json(await wb.lote())));
router.get('/trust/lote.jwt', wrap(async (_req, res) => res.type('application/jose').send((await wb.loteSigned()).jwt)));
router.get('/trust/lote.jws', wrap(async (_req, res) => { const s = await wb.loteSigned(); res.type('application/jose+json').json(toGeneralJws(s.jwt, s.pq ? [s.pq] : [])); })); // + ML-DSA signature
router.get('/.well-known/authzen-configuration', (_req, res) => res.json(wb.authzenMetadata()));
router.post('/trust/evaluation', wrap(async (req, res) => res.json(await wb.evaluate(req.body || {}))));
router.get('/registrar/relying-parties/:id', wrap(async (req, res) => json(res, await ident.registrationEntry(req.params.id))));
router.get('/interop/webuild', wrap(async (_req, res) => res.json(await lab.webuildConformance())));
router.post('/wallets/:id/inbox', wrap(async (req, res) => res.status(202).json(await pres.receiveInbox(req.params.id, req.body || {}))));

// Proofs created by a holder: the package (machines) and a verified view (people). The secret k is in the link.
router.get('/proofs/:id', wrap(async (req, res) => res.json(await proofs.getProof(req.params.id, req.query.k))));
router.get('/proofs/:id/verify', wrap(async (req, res) => res.json(await proofs.verifyProof(req.params.id, req.query.k))));
// Anyone can check a proof package they were given.
router.post('/verify/presentation', wrap(async (req, res) => res.json(await proofs.verifyPackage(req.body || {}))));

// Reference BTN registry: Event Registry, Consent Registry, document state.
if (config.enableBtnRegistry) {
  router.get('/btn-registry/did.json', wrap(async (_req, res) => json(res, await reg.registryDidDoc())));
  router.get('/btn-registry/event-types', (_req, res) => res.json({ spec: 'BTNTradeEvent/1.0', categories: CATEGORIES, types: EVENT_TYPES }));
  router.post('/btn-registry/events', wrap(async (req, res) => res.status(201).json(await reg.ingest(req.body || {}))));
  router.get('/btn-registry/events', wrap(async (req, res) => res.json({ events: await reg.query(req.query) })));
  router.get('/btn-registry/events/:id', wrap(async (req, res) => res.json(await reg.getEvent(req.params.id))));
  router.get('/btn-registry/consents/:id', wrap(async (req, res) => res.json(await reg.consentStatus(req.params.id))));
  router.get('/btn-registry/documents/:key', wrap(async (req, res) => res.json(await reg.documentState(req.params.key))));
  router.get('/btn-registry/chain', wrap(async (_req, res) => res.json(await reg.verifyChain())));
  router.get('/btn-registry/checkpoints/latest', wrap(async (_req, res) => res.json(await reg.latestCheckpoint() || { checkpoint: null })));
  router.get('/btn-registry/checkpoints/verify', wrap(async (_req, res) => res.json(await reg.verifyCheckpoint())));
  router.get('/btn-registry/stats', wrap(async (_req, res) => res.json(await reg.stats())));
}

// Wallet-to-wallet requests: a wallet asks another wallet for credentials. Always on: it is part of the wallet itself.
router.get('/wallets/:id/exchange/requests/:rid/object', wrap(async (req, res) => {
  const jwt = await xch.peerRequestObject(req.params.id, req.params.rid);
  if (!jwt) throw notFound();
  res.type('application/oauth-authz-req+jwt').send(jwt);
}));
router.post('/wallets/:id/exchange/response/:rid', express.urlencoded({ extended: false }), wrap(async (req, res) => res.json(await xch.receivePeerResponse(req.params.id, req.params.rid, req.body || {}))));

if (config.enableIssuerKit) {
  // OAuth / OpenID4VCI errors use the {error, error_description} shape
  const oauth = (fn) => wrap(async (req, res) => {
    try { await fn(req, res); } catch (e) {
      const code = e.code || 'invalid_request';
      res.status(code === 'invalid_token' ? 401 : e.status && e.status !== 400 ? e.status : 400).json({ error: code, error_description: e.message });
    }
  });
  const meta = (fn) => wrap(async (req, res) => json(res, await fn(req.params.slug)));
  router.get('/issuers/:slug/did.json', meta(issuer.issuerDidDoc));
  // metadata at both the legacy path and the RFC 8615 well-known insertion path
  router.get('/issuers/:slug/.well-known/openid-credential-issuer', meta(issuer.issuerMetadata));
  router.get('/.well-known/openid-credential-issuer/issuers/:slug', meta(issuer.issuerMetadata));
  router.get('/issuers/:slug/.well-known/oauth-authorization-server', meta(issuer.authServerMetadata));
  router.get('/.well-known/oauth-authorization-server/issuers/:slug', meta(issuer.authServerMetadata));
  router.get('/.well-known/jwt-vc-issuer/issuers/:slug', meta(issuer.jwtVcIssuerMetadata));
  router.get('/issuers/:slug/offers/:id', wrap(async (req, res) => json(res, await issuer.offerObject(req.params.slug, req.params.id, req.query.c))));
  router.post('/issuers/:slug/par', express.urlencoded({ extended: false }), oauth(async (req, res) => res.status(201).json(await issuer.parEndpoint(req.params.slug, req.body || {}, req.headers))));
  router.get('/issuers/:slug/authorize', oauth(async (req, res) => res.redirect(302, (await issuer.authorizeEndpoint(req.params.slug, req.query)).redirect)));
  router.post('/issuers/:slug/token', express.urlencoded({ extended: false }), oauth(async (req, res) => res.set('cache-control', 'no-store').json(await issuer.tokenEndpoint(req.params.slug, req.body || {}, req.headers))));
  router.post('/issuers/:slug/nonce', oauth(async (req, res) => res.set('cache-control', 'no-store').json(await issuer.nonceEndpoint(req.params.slug))));
  router.post('/issuers/:slug/credential', oauth(async (req, res) => { const r = await issuer.credentialEndpoint(req.params.slug, req.headers.authorization, req.body || {}, req.headers); res.status(r.status).json(r.body); }));
  router.post('/issuers/:slug/deferred_credential', oauth(async (req, res) => { const r = await issuer.deferredEndpoint(req.params.slug, req.headers.authorization, req.body || {}, req.headers); res.status(r.status).json(r.body); }));
  router.post('/issuers/:slug/notification', oauth(async (req, res) => { const r = await issuer.notificationEndpoint(req.params.slug, req.headers.authorization, req.body || {}, req.headers); res.status(r.status).end(); }));
  router.post('/issuers/:slug/reissue', oauth(async (req, res) => res.json(await issuer.reissueEndpoint(req.params.slug, req.body || {}))));
  router.get('/issuers/:slug/status/:purpose', wrap(async (req, res) => {
    const t = await issuer.statusListToken(req.params.slug, req.params.purpose);
    if (!t) throw notFound();
    res.set('cache-control', 'public, max-age=30').json({ token: t });
  }));
  router.get('/issuers/:slug/token-status', wrap(async (req, res) => {
    const t = await issuer.tokenStatusList(req.params.slug);
    if (!t) throw notFound();
    res.set('cache-control', 'public, max-age=30').type('application/statuslist+jwt').send(t);
  }));
  router.get('/issuers/:slug/registry/:jti', wrap(async (req, res) => json(res, await issuer.registryEntry(req.params.slug, decodeURIComponent(req.params.jti)))));
}
// SD-JWT VC type metadata and the BTN JSON-LD context (used by every issuer)
router.get('/vct/:type', wrap(async (req, res) => json(res, await issuer.typeMetadata(req.params.type))));
router.get('/contexts/btn/v1', (_req, res) => res.type('application/ld+json').set('cache-control', 'public, max-age=86400').json(BTN_CONTEXT));

if (config.enableVerifierKit) {
  router.get('/verifiers/:slug/did.json', wrap(async (req, res) => json(res, await verifier.verifierDidDoc(req.params.slug))));
  router.get('/verifier/requests/:id/object', wrap(async (req, res) => {
    const jwt = await verifier.requestObject(req.params.id);
    if (!jwt) throw notFound();
    res.type('application/oauth-authz-req+jwt').send(jwt);
  }));
  // request_uri_method=post: the wallet sends its capabilities and a wallet_nonce, which we echo in the signed request
  router.post('/verifier/requests/:id/object', express.urlencoded({ extended: false }), wrap(async (req, res) => {
    const jwt = await verifier.requestObject(req.params.id, { walletNonce: req.body?.wallet_nonce || null });
    if (!jwt) throw notFound();
    res.type('application/oauth-authz-req+jwt').send(jwt);
  }));
  router.post('/verifier/response/:id', express.urlencoded({ extended: false }), wrap(async (req, res) => res.json(await verifier.receiveResponse(req.params.id, req.body || {}))));
  router.post('/verifier/notify/:id', wrap(async (req, res) => {
    try { res.json(await verifier.receiveNotice(req.params.id, req.body || {})); } catch (e) { throw e.status ? e : bad(e.message, 'bad_notice'); }
  }));
}
