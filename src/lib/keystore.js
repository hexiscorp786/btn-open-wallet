import { db, j } from '../db.js';
import { encrypt, decrypt } from './crypto.js';
import { generateKey, sign, algForJwk, publicOnly, isKem } from './jose.js';
import { b64u } from './util.js';

// KeyStore interface: createKey / getSigner / getPublicJwk / listKeys.
// The default implementation keeps private keys encrypted (AES-256-GCM) in the database.
// To use an HSM or cloud KMS, replace this file with one exposing the same functions.
//
// Each DID can have several keys:  #key-1 Ed25519 (EdDSA, default)
//                                  #key-p256 P-256 (ES256: HAIP, EU wallets, X.509, mdoc)
//                                  #key-pq ML-DSA-44 (post-quantum, Data Integrity hybrid proofs)
//                                  #key-mldsa65 ML-DSA-65 (post-quantum companion signatures, anchors)
//                                  #key-mldsa87 ML-DSA-87 (optional, CNSA 2.0 level)
//                                  #key-slh SLH-DSA-SHA2-128s (hash-based, registry checkpoints)
//                                  #key-kem X-Wing (ML-KEM-768 + X25519, quantum-safe encryption)
//                                  any other algorithm: #key-<name in lower case>, e.g. #key-ml-kem-1024-p384, #key-slh-dsa-sha2-256s

const LEGACY_IDS = { EdDSA: 'key-1', ES256: 'key-p256', 'ML-DSA-44': 'key-pq', 'ML-DSA-65': 'key-mldsa65', 'ML-DSA-87': 'key-mldsa87', 'SLH-DSA-SHA2-128s': 'key-slh', 'X-Wing': 'key-kem' };
export const keyIdFor = (alg) => LEGACY_IDS[alg] || `key-${String(alg).toLowerCase()}`;
export const KEY_IDS = new Proxy(LEGACY_IDS, { get: (t, k) => (typeof k === 'string' ? keyIdFor(k) : undefined) });

export async function createKey(ownerType, ownerId, did, q = db, { alg = 'EdDSA', keyId } = {}) {
  const { publicJwk, privateJwk } = generateKey(alg);
  const didUrl = `${did}#${keyId || KEY_IDS[alg]}`;
  await q.query('insert into keys(did_url, owner_type, owner_id, public_jwk, private_enc) values($1,$2,$3,$4::jsonb,$5) on conflict (did_url) do nothing', [
    didUrl, ownerType, String(ownerId), JSON.stringify(publicJwk), encrypt(JSON.stringify(privateJwk)),
  ]);
  return { didUrl, publicJwk };
}

// Make sure a DID has a key of this algorithm (created on first use).
export async function ensureKey(did, alg, ownerType = 'derived', ownerId = did) {
  const didUrl = `${did}#${KEY_IDS[alg]}`;
  if (!(await db.one('select 1 as x from keys where did_url=$1', [didUrl]))) await createKey(ownerType, ownerId, did, db, { alg });
  return didUrl;
}

export async function getSigner(didUrl) {
  const row = await db.one('select public_jwk, private_enc from keys where did_url=$1', [didUrl]);
  if (!row) throw new Error(`No signing key for ${didUrl}`);
  const priv = JSON.parse(decrypt(row.private_enc));
  const alg = algForJwk(row.public_jwk);
  return {
    kid: didUrl,
    alg,
    publicJwk: row.public_jwk,
    sign: (data) => sign(priv, data, alg),
    signJwt: (header, payload, { kid = true } = {}) => {
      const h = { alg, ...header, ...(kid && !header.jwk && !header.x5c ? { kid: didUrl } : {}) };
      const input = `${b64u.encJson(h)}.${b64u.encJson(payload)}`;
      return `${input}.${b64u.enc(sign(priv, input, alg))}`;
    },
    privateJwk: () => priv, // for JWE decryption with an ES256 key
  };
}

export async function getPublicJwk(didUrl) {
  const row = await db.one('select public_jwk from keys where did_url=$1', [didUrl]);
  return row?.public_jwk || null;
}
export async function listKeys(did) {
  return db.query("select did_url, public_jwk from keys where did_url like $1 order by did_url", [`${did}#%`]);
}

const vmType = (jwk) => (jwk.kty === 'AKP' ? 'JsonWebKey' : 'JsonWebKey');
export const didDocument = (did, publicJwk, extraKeys = []) => {
  const keys = [{ id: `${did}#key-1`, jwk: publicJwk }, ...extraKeys.filter((k) => k.id !== `${did}#key-1`)];
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/jwk/v1'],
    id: did,
    verificationMethod: keys.map((k) => ({ id: k.id, type: vmType(k.jwk), controller: did, publicKeyJwk: publicOnly(k.jwk) })),
    authentication: keys.filter((k) => !isKem(k.jwk.alg)).map((k) => k.id),
    assertionMethod: keys.filter((k) => !isKem(k.jwk.alg)).map((k) => k.id),
    ...(keys.some((k) => k.jwk.kty === 'EC' || isKem(k.jwk.alg)) ? { keyAgreement: keys.filter((k) => k.jwk.kty === 'EC' || isKem(k.jwk.alg)).map((k) => k.id) } : {}),
  };
};
// DID document with ALL keys stored for that DID.
export async function fullDidDocument(did) {
  const keys = await listKeys(did);
  const k1 = keys.find((k) => k.did_url === `${did}#key-1`);
  if (!k1) return null;
  return didDocument(did, k1.public_jwk, keys.map((k) => ({ id: k.did_url, jwk: k.public_jwk })));
}
export { j };
