import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';
import { db } from './db.js';
import { authenticate, csrfGuard, errorHandler } from './middleware.js';
import { router as walletRouter } from './routes/wallet.js';
import { router as adminRouter } from './routes/admin.js';
import { router as protocolRouter } from './routes/protocol.js';
import { seedCredentialTypes } from './services/credentialTypes.js';
import { bootstrapAdmin } from './services/accounts.js';
import { refreshAll } from './services/vault.js';
import { purgeExpiredReceived } from './services/exchange.js';
import { seedDemo } from './services/demo.js';
import { ensureRegistryKey } from './services/btnRegistry.js';
import { deliver } from './services/btnEvents.js';
import { expireDue } from './services/consent.js';
import { collectDeferred } from './services/vault.js';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { TLS_GROUPS } from './lib/safefetch.js';
import { createCheckpoint } from './services/btnRegistry.js';
import { router as agentRouter } from './routes/agent.js';
import { deliverWebhooks } from './services/apps.js';
import { ensureProviderKey } from './services/walletProvider.js';
import { ensureTrustAnchorKeys } from './services/trustProtocols.js';

const here = path.dirname(fileURLToPath(import.meta.url));

export async function buildApp() {
  await db.init();
  await seedCredentialTypes();
  await bootstrapAdmin();
  await ensureRegistryKey();
  await ensureProviderKey();
  await ensureTrustAnchorKeys();
  if (config.seedDemo) await seedDemo();

  const app = express();
  if (config.trustProxy) app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(helmet({
    contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], frameAncestors: ["'none'"], objectSrc: ["'none'"], baseUri: ["'self'"], formAction: ["'self'"] } },
    crossOriginEmbedderPolicy: false,
  }));
  // documents sent by registered delivery (and checked against eInvoice attestations) may be up to 5 MB
  const bigBody = /^\/(api\/wallets\/[^/]+\/(deliveries|credentials\/[^/]+\/einvoice-check)|wallets\/[^/]+\/deliveries)$/;
  app.use(express.json({ limit: '8mb', type: (req) => bigBody.test(req.path) && /json/.test(req.headers['content-type'] || '') }));
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());

  app.get('/healthz', async (_req, res) => {
    try { await db.query('select 1'); res.json({ ok: true, database: db.kind }); } catch { res.status(503).json({ ok: false }); }
  });

  // public protocol endpoints (DIDs, issuance, presentation) — generous limit, no cookies
  // The server talks to itself (its own registry, DIDs, issuer and verifier kits) over loopback; those calls are not rate limited.
  const internal = (req) => !req.headers['x-forwarded-for'] && ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
  app.use(rateLimit({ windowMs: 60000, limit: 300, standardHeaders: true, legacyHeaders: false, skip: internal }));
  app.use(protocolRouter);

  // application API
  app.use('/api/auth/login', rateLimit({ windowMs: 15 * 60000, limit: 30, standardHeaders: true, legacyHeaders: false, message: { error: { code: 'rate_limited', message: 'Too many attempts. Wait a few minutes.' } } }));
  app.use('/api/auth/register', rateLimit({ windowMs: 60 * 60000, limit: 20, standardHeaders: true, legacyHeaders: false, message: { error: { code: 'rate_limited', message: 'Too many sign-ups from this address.' } } }));
  app.use('/api/agent', agentRouter); // connected apps and AI agents (Bearer btnapp_…)
  app.use('/api', authenticate, csrfGuard, walletRouter, adminRouter);
  app.use('/api', (_req, res) => res.status(404).json({ error: { code: 'not_found', message: 'No such endpoint' } }));

  // the web SDK is loaded by other websites
  app.use('/sdk', (_req, res, next) => { res.set({ 'cross-origin-resource-policy': 'cross-origin', 'access-control-allow-origin': '*', 'cache-control': 'public, max-age=3600' }); next(); });
  app.use(express.static(path.join(here, '..', 'public'), { setHeaders: (res, p) => { if (p.endsWith('.html')) res.setHeader('cache-control', 'no-cache'); } }));
  app.use(errorHandler);
  return app;
}

export async function start() {
  const app = await buildApp();
  // optional native TLS with the hybrid post-quantum key exchange (otherwise TLS ends at your proxy / load balancer)
  const tlsOpts = config.tlsCertFile && config.tlsKeyFile ? { cert: fs.readFileSync(config.tlsCertFile), key: fs.readFileSync(config.tlsKeyFile), minVersion: 'TLSv1.2', ...(TLS_GROUPS ? { ecdhCurve: TLS_GROUPS } : {}) } : null;
  const server = (tlsOpts ? https.createServer(tlsOpts, app) : http.createServer(app)).listen(config.port, () => {
    console.log(`BTN Open Wallet listening on :${config.port}`);
    console.log(`Public URL: ${config.publicUrl}   DID base: ${config.didBase}   Database: ${db.kind}`);
  });
  const timer = setInterval(() => { purgeExpiredReceived().catch(() => {}); expireDue().catch(() => {}); refreshAll().catch((e) => console.error('status refresh', e.message)); }, config.statusRefreshMinutes * 60000);
  timer.unref();
  // BTN events: retry anything not yet delivered to the registry
  const evTimer = setInterval(() => { deliver().catch(() => {}); collectDeferred().catch(() => {}); deliverWebhooks().catch(() => {}); }, 60000);
  evTimer.unref();
  // quantum-safe registry checkpoint every hour (only when new events arrived)
  const cpTimer = setInterval(() => { if (config.enableBtnRegistry) createCheckpoint().catch((e) => console.error('checkpoint', e.message)); }, 3600000);
  cpTimer.unref();
  const stop = async () => { clearInterval(timer); server.close(); await db.close(); process.exit(0); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
  return { app, server };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  start().catch((e) => { console.error('Failed to start:', e); process.exit(1); });
}
