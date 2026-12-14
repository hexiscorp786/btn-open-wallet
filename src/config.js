import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PROFILES, resolveProfile, ML_DSA_SETS, BACKUP_SIGNATURE_SETS } from './lib/pqSuites.js';

const env = process.env;
const port = Number(env.PORT || 3000);
const isProd = env.NODE_ENV === 'production';
const pqProfile = resolveProfile(env.PQ_PROFILE);

function bool(v, dflt) {
  if (v === undefined || v === '') return dflt;
  return ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase());
}

const publicUrl = (
  env.PUBLIC_URL ||
  env.RENDER_EXTERNAL_URL ||
  (env.RAILWAY_PUBLIC_DOMAIN ? `https://${env.RAILWAY_PUBLIC_DOMAIN}` : '') ||
  `http://localhost:${port}`
).replace(/\/+$/, '');

const dataDir = path.resolve(env.DATA_DIR || './data');

// MASTER_KEY protects every private key and every stored credential.
// In production it MUST be supplied (and backed up). In development one is generated once.
let masterSecret = env.MASTER_KEY;
if (!masterSecret) {
  if (isProd) {
    console.error('FATAL: MASTER_KEY is not set. Set a long random value (32+ characters) and keep a backup of it.');
    process.exit(1);
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const f = path.join(dataDir, '.master_key');
  if (fs.existsSync(f)) masterSecret = fs.readFileSync(f, 'utf8').trim();
  else {
    masterSecret = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(f, masterSecret, { mode: 0o600 });
  }
}
if (masterSecret.length < 24) {
  console.error('FATAL: MASTER_KEY must be at least 24 characters.');
  process.exit(1);
}

const derive = (info) =>
  // The label below is a cryptographic key-derivation context, not a display name. It is kept as is so keys derived from an existing MASTER_KEY do not change.
  Buffer.from(crypto.hkdfSync('sha256', Buffer.from(masterSecret), Buffer.from('entity-locker-v1'), Buffer.from(info), 32));

const url = new URL(publicUrl);
const didHost = url.host.replace(':', '%3A');

export const config = {
  port,
  isProd,
  publicUrl,
  origin: url.origin,
  host: url.host,
  didBase: `did:web:${didHost}`,
  databaseUrl: env.DATABASE_URL || '',
  databaseSsl: bool(env.DATABASE_SSL, false),
  dataDir,
  encKey: derive('data-encryption'),
  sessionKey: derive('session-signing'),
  pairwiseKey: derive('pairwise-subjects'), // per-relying-party sign-in keys (SIOPv2 pairwise pseudonyms)
  sessionHours: Number(env.SESSION_HOURS || 8),
  adminEmail: (env.ADMIN_EMAIL || '').toLowerCase(),
  adminPassword: env.ADMIN_PASSWORD || '',
  allowSignup: bool(env.ALLOW_SIGNUP, !isProd),
  // Test kits: switch off in a real deployment, where issuers and verifiers are other organisations.
  enableIssuerKit: bool(env.ENABLE_ISSUER_KIT, true),
  enableVerifierKit: bool(env.ENABLE_VERIFIER_KIT, true),
  seedDemo: bool(env.SEED_DEMO, !isProd),
  trustRegistryUrl: (env.TRUST_REGISTRY_URL || '').replace(/\/+$/, ''),
  // BTN registry: where signed BTN events (credential, consent, document, financing) are sent.
  // By default the built-in reference registry on this same server is used.
  btnEvents: bool(env.BTN_EVENTS, true),
  btnRegistryUrl: (env.BTN_REGISTRY_URL || `${url.origin}/btn-registry`).replace(/\/+$/, ''),
  enableBtnRegistry: bool(env.ENABLE_BTN_REGISTRY, true),
  // Open protocols
  walletClientId: env.WALLET_CLIENT_ID || 'btn-open-wallet',
  // wallet providers whose wallet attestations an issuer accepts (this server's own provider is always included)
  walletProviders: [`did:web:${didHost}:wallet-provider`, ...(env.WALLET_PROVIDERS || '').split(',').map((x) => x.trim()).filter(Boolean)],
  pqHybrid: bool(env.PQ_HYBRID, false),
  requireWalletAttestation: bool(env.REQUIRE_WALLET_ATTESTATION, false),
  hostname: url.hostname,
  recognizedRegistries: (env.RECOGNIZED_REGISTRIES || '').split(',').map((x) => x.trim()).filter(Boolean),
  federationAnchorKeys: (env.FEDERATION_ANCHOR_KIDS || '').split(',').map((x) => x.trim()).filter(Boolean),          // add a post-quantum ML-DSA proof to JSON-LD credentials
  defaultFormat: env.DEFAULT_CREDENTIAL_FORMAT || 'vc+sd-jwt',
  // Post-quantum policy for BTN's own signed objects (consent receipts, events, receipts, notices, anchors, webhooks):
  //   hybrid (default): classical + ML-DSA-65 companion signature, accepted with or without one from others
  //   pq-required: as hybrid, and objects from others must carry a valid post-quantum signature
  //   classic: no post-quantum signatures
  // step-up ("confirm it is you") for sensitive actions and risky shares: sensitive (default) | always | off
  stepUpMode: ['sensitive', 'always', 'off'].includes(env.STEP_UP) ? env.STEP_UP : 'sensitive',
  stepUpMinutes: Number(env.STEP_UP_MINUTES || 10),
  shareVelocityLimit: Number(env.SHARE_VELOCITY_LIMIT || 20),
  tlsCertFile: env.TLS_CERT_FILE || '', tlsKeyFile: env.TLS_KEY_FILE || '',
  cryptoPolicy: ['hybrid', 'pq-required', 'classic'].includes(env.CRYPTO_POLICY) ? env.CRYPTO_POLICY : 'hybrid',
  // BTN crypto profile: balanced (NIST category 3, the default) or high (category 5: CNSA 2.0, ASD, India CII). See docs/PQ-STANDARDS.md.
  pqProfile,
  pqAlg: ML_DSA_SETS.includes(env.PQ_SIGNATURE_ALG) ? env.PQ_SIGNATURE_ALG : PROFILES[pqProfile].sig,
  // the second, hash-based signature on registry checkpoints (any of the 12 SLH-DSA parameter sets of FIPS 205)
  pqBackupAlg: BACKUP_SIGNATURE_SETS.includes(env.PQ_BACKUP_SIGNATURE_ALG) ? env.PQ_BACKUP_SIGNATURE_ALG : PROFILES[pqProfile].backupSig,
  // standalone ML-KEM (FIPS 203) in encrypted answers. Off by default: Germany (BSI) and France (ANSSI) want post-quantum only ever combined with classical.
  pqAllowPure: bool(env.PQ_ALLOW_PURE_KEM, false),
  // FN-DSA (Falcon): FIPS 206 is still a draft, so it is refused unless an operator turns it on, and it is never used by default
  pqExperimental: bool(env.PQ_EXPERIMENTAL, false),
  // proof for JSON-LD credentials: eddsa-jcs-2022 (default), eddsa-rdfc-2022, or Ed25519Signature2020 (MOSIP Inji, Sunbird RC)
  ldpSuite: env.LDP_CRYPTOSUITE || 'eddsa-jcs-2022',
  // W3C VC API: bearer token for /vc-api/credentials/issue and /status (empty = those two are switched off)
  vcApiToken: env.VC_API_TOKEN || (isProd ? '' : 'dev-only-vc-api-token'),
  // SSRF protection for outbound calls to issuers, verifiers and DID hosts.
  blockPrivateNetworks: bool(env.BLOCK_PRIVATE_NETWORKS, isProd),
  allowHttp: bool(env.ALLOW_HTTP_OUTBOUND, !isProd),
  statusRefreshMinutes: Number(env.STATUS_REFRESH_MINUTES || 15),
  statusListSize: 131072,
  corsOrigins: (env.CORS_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean),
  trustProxy: bool(env.TRUST_PROXY, true),
};
