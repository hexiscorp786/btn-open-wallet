import crypto from 'node:crypto';
import { db } from '../db.js';
import { config } from '../config.js';
import { TLS_GROUPS, TLS_GROUP_LIST } from '../lib/safefetch.js';
import { ALGORITHMS, PROFILES, JURISDICTIONS, coverage, checkProfile, kemOffer, algorithm } from '../lib/pqSuites.js';

// ----------------------------------------------------------------------------
// Quantum readiness and the Cryptography Bill of Materials (CBOM, CycloneDX 1.6).
// ----------------------------------------------------------------------------

// NIST post-quantum security category (0 = broken by a large quantum computer)
const ALG = {
  EdDSA: { name: 'Ed25519', primitive: 'signature', curve: 'Ed25519', nist: 0, standard: 'RFC 8032' },
  ES256: { name: 'ECDSA P-256 with SHA-256', primitive: 'signature', curve: 'P-256', nist: 0, standard: 'FIPS 186-5' },
  'ECDH-ES': { name: 'ECDH-ES P-256 + Concat KDF', primitive: 'key-agree', curve: 'P-256', nist: 0, standard: 'RFC 7518' },
  'AES-256-GCM': { name: 'AES-256-GCM', primitive: 'ae', param: '256', nist: 5, standard: 'FIPS 197, SP 800-38D' },
  'AES-128-GCM': { name: 'AES-128-GCM', primitive: 'ae', param: '128', nist: 1, standard: 'FIPS 197, SP 800-38D' },
  'SHA-256': { name: 'SHA-256', primitive: 'hash', param: '256', nist: 2, standard: 'FIPS 180-4' },
  'HMAC-SHA256': { name: 'HMAC-SHA256', primitive: 'mac', param: '256', nist: 2, standard: 'FIPS 198-1' },
  scrypt: { name: 'scrypt', primitive: 'kdf', nist: 2, standard: 'RFC 7914' },
};
// every post-quantum algorithm comes from the standards catalogue (src/lib/pqSuites.js)
for (const a of ALGORITHMS) {
  if (a.impl === 'no') continue;
  ALG[a.id] = { name: a.kind === 'tls-group' ? `${a.id} (TLS 1.3)` : a.id, primitive: a.kind === 'signature' ? 'signature' : 'kem', param: a.id.replace(/^(ML-DSA|ML-KEM|SLH-DSA|FN-DSA)-/, ''), nist: a.level ?? 0, standard: a.standard };
}

/** Where each kind of cryptography is used, and how safe it is against a future quantum computer. */
export function readiness() {
  const hybrid = config.cryptoPolicy !== 'classic';
  const rows = [
    { area: 'Credentials (SD-JWT VC, mdoc, JWT VC)', algs: ['ES256', 'EdDSA', ...(hybrid ? [config.pqAlg] : [])], level: hybrid ? 'protected' : 'exposed',
      how: hybrid ? `Signed as the standards require today (ECDSA / EdDSA); every credential also gets a ${config.pqAlg} anchor at the issuer registry, which verifiers check` : 'Classical signatures only', next: 'Switch to post-quantum credential signatures when IETF / ISO publish them (in the works)' },
    { area: 'JSON-LD credentials', algs: ['EdDSA', ...(config.pqHybrid ? ['ML-DSA-44'] : []), ...(hybrid ? [config.pqAlg] : [])], level: config.pqHybrid || hybrid ? 'protected' : 'exposed',
      how: config.pqHybrid ? 'Hybrid proof set: Ed25519 + ML-DSA-44 (W3C quantum-safe cryptosuite draft), plus the registry anchor' : 'Ed25519 proof plus the registry anchor (set PQ_HYBRID=true to embed an ML-DSA proof too)', next: '' },
    { area: 'Consent receipts, BTN events, registry receipts, notices, webhooks', algs: ['EdDSA', ...(hybrid ? [config.pqAlg] : [])], level: hybrid ? 'safe' : 'exposed',
      how: hybrid ? `Ed25519 + ${config.pqAlg} companion signature (RFC 7515 General JWS)` : 'Ed25519 only', next: '' },
    { area: 'BTN registry log', algs: ['SHA-256', config.pqAlg, config.pqBackupAlg], level: 'safe', how: `SHA-256 hash chain; hourly checkpoints signed with ${config.pqAlg} (lattices) and ${config.pqBackupAlg} (hash-based)`, next: '' },
    { area: 'Encrypted answers to verifiers', algs: hybrid ? [...kemOffer(config), 'ECDH-ES'] : ['ECDH-ES'], level: hybrid ? 'protected' : 'exposed',
      how: hybrid ? `${kemOffer(config).join(' / ')} (ML-KEM, FIPS 203, combined with a classical curve) whenever the verifier offers it (BTN verifiers do); ECDH-ES for others` : 'ECDH-ES only', next: 'Other verifiers need to offer a post-quantum key (IETF JOSE work in progress)' },
    { area: 'Network (TLS)', algs: TLS_GROUP_LIST, level: TLS_GROUPS ? (config.tlsCertFile ? 'safe' : 'protected') : 'exposed',
      how: TLS_GROUPS ? `Outbound calls offer ${TLS_GROUP_LIST.join(', ')} first${config.tlsCertFile ? '; this server also serves it' : '; inbound TLS ends at your proxy: enable the hybrid group there (Cloudflare, AWS, nginx with OpenSSL 3.5)'}` : 'This Node.js build has no ML-KEM (needs OpenSSL 3.5)', next: '' },
    { area: 'Keys and data at rest', algs: ['AES-256-GCM'], level: 'safe', how: 'AES-256-GCM (Grover leaves 128-bit security)', next: 'Use an HSM / KMS for production keys' },
    { area: 'Passwords and sessions', algs: ['scrypt', 'HMAC-SHA256'], level: 'safe', how: 'scrypt hashes, HMAC-SHA256 sessions, plus passkeys', next: '' },
    { area: 'Short-lived proofs (DPoP, wallet attestation, request objects, key binding)', algs: ['ES256', 'EdDSA'], level: 'low-risk',
      how: 'Valid for minutes: forging one needs a quantum computer working in real time, not years later', next: 'Follow OpenID4VC when PQ algorithms are profiled' },
  ];
  const score = Math.round((rows.filter((r) => ['safe', 'protected', 'low-risk'].includes(r.level)).length / rows.length) * 100);
  return { policy: config.cryptoPolicy, profile: config.pqProfile, pqSignature: config.pqAlg, pqBackupSignature: config.pqBackupAlg, tlsGroups: TLS_GROUPS, score, rows };
}

/** CycloneDX 1.6 Cryptography Bill of Materials for this deployment. */
export async function cbom() {
  const keyRows = await db.query("select public_jwk->>'alg' as alg, public_jwk->>'kty' as kty, public_jwk->>'crv' as crv, count(*)::int as n from keys group by 1,2,3");
  const keyAlg = (r) => r.alg || (r.crv === 'Ed25519' ? 'EdDSA' : r.crv === 'P-256' ? 'ES256' : r.kty);
  const counts = Object.fromEntries(keyRows.map((r) => [keyAlg(r), r.n]));
  const used = new Set(['EdDSA', 'ES256', 'ECDH-ES', 'AES-256-GCM', 'AES-128-GCM', 'SHA-256', 'HMAC-SHA256', 'scrypt', 'ML-DSA-44', config.pqAlg, config.pqBackupAlg, ...kemOffer(config), ...TLS_GROUP_LIST, ...Object.keys(counts)]);
  const components = [...used].filter((a) => ALG[a]).map((a) => ({
    type: 'cryptographic-asset', 'bom-ref': `crypto/${a}`, name: ALG[a].name,
    cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: ALG[a].primitive, ...(ALG[a].param ? { parameterSetIdentifier: ALG[a].param } : {}), ...(ALG[a].curve ? { curve: ALG[a].curve } : {}), nistQuantumSecurityLevel: ALG[a].nist, implementationPlatform: 'generic' }, oid: undefined },
    properties: [{ name: 'btn:standard', value: ALG[a].standard }, { name: 'btn:keysInUse', value: String(counts[a] || 0) }],
  }));
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString(), component: { type: 'application', name: 'BTN Open Wallet', version: process.env.npm_package_version || '1' }, properties: [{ name: 'btn:cryptoPolicy', value: config.cryptoPolicy }, { name: 'btn:pqProfile', value: config.pqProfile }] },
    components,
  };
}

// ---------------------------------------------------------------- standards coverage
const runtime = () => ({ tlsGroups: TLS_GROUP_LIST, cbom: true });
const settings = () => ({ pqProfile: config.pqProfile, pqAlg: config.pqAlg, pqBackupAlg: config.pqBackupAlg, pqAllowPure: config.pqAllowPure, cryptoPolicy: config.cryptoPolicy, tlsCertFile: config.tlsCertFile });

/** Which post-quantum standards BTN covers: per country or body, per algorithm, and a self-check of this deployment's profile. */
export function standards() {
  const cfg = settings(); const rt = runtime();
  return {
    asOf: '2026-12', profile: { active: config.pqProfile, ...checkProfile(config.pqProfile, cfg, rt), available: Object.fromEntries(Object.entries(PROFILES).map(([k, v]) => [k, { label: v.label, summary: v.summary }])) },
    jurisdictions: coverage(cfg, rt),
    algorithms: ALGORITHMS.map((a) => ({ ...a, enabled: a.impl === 'no' ? false : a.impl === 'experimental' ? config.pqExperimental : true })),
    counts: { jurisdictions: JURISDICTIONS.length, implemented: ALGORITHMS.filter((a) => a.impl === 'yes').length, experimental: ALGORITHMS.filter((a) => a.impl === 'experimental').length, notImplemented: ALGORITHMS.filter((a) => a.impl === 'no').length },
  };
}

/** Public, secret-free description of what this deployment speaks, so peers can pick algorithms (GET /.well-known/btn-crypto). */
export function cryptoCapabilities() {
  const kem = kemOffer(config);
  return {
    profile: config.pqProfile, policy: config.cryptoPolicy,
    signatures: { classical: ['EdDSA', 'ES256'], companion: config.cryptoPolicy === 'classic' ? null : config.pqAlg, checkpointBackup: config.pqBackupAlg, verifies: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...ALGORITHMS.filter((a) => a.id.startsWith('SLH-DSA')).map((a) => a.id), ...(config.pqExperimental ? ['FN-DSA-512', 'FN-DSA-1024'] : [])] },
    keyEncapsulation: { offered: config.cryptoPolicy === 'classic' ? [] : kem, accepted: [...kem], standaloneMlKem: config.pqAllowPure, classical: 'ECDH-ES (P-256)' },
    contentEncryption: PROFILES[config.pqProfile].enc,
    tls: { groups: TLS_GROUP_LIST, terminatedHere: !!config.tlsCertFile },
    notes: 'Algorithm names follow draft-ietf-cose-dilithium, draft-ietf-cose-sphincs-plus and draft-ietf-jose-pqc-kem where those define them; hybrids use BTN profile names.',
  };
}
export { algorithm };
