import { db } from '../db.js';
import { config } from '../config.js';
import { createKey, getSigner, ensureKey, fullDidDocument } from '../lib/keystore.js';
import { nowSec, randomToken } from '../lib/util.js';

// ----------------------------------------------------------------------------
// WALLET PROVIDER. The organisation running this wallet vouches for each wallet
// instance with a short-lived "wallet attestation" (OAuth Client Attestation):
// "this key belongs to a genuine BTN Open Wallet instance". Issuers can require it
// before issuing. Production: keys in an HSM, instances checked with device attestation.
// ----------------------------------------------------------------------------

export const providerDid = () => `${config.didBase}:wallet-provider`;

export async function ensureProviderKey() {
  if (!(await db.one('select 1 as x from keys where did_url=$1', [`${providerDid()}#key-1`]))) await createKey('wallet-provider', 'wallet-provider', providerDid());
}
export const providerDidDoc = () => fullDidDocument(providerDid());

// Attestation for a wallet: binds the wallet's P-256 instance key; plus the proof-of-possession for one authorization server.
export async function attestationHeaders(wallet, aud) {
  const instanceKid = await ensureKey(wallet.did, 'ES256', 'wallet', wallet.id);
  const instance = await getSigner(instanceKid);
  const provider = await getSigner(`${providerDid()}#key-1`);
  const att = provider.signJwt({ typ: 'oauth-client-attestation+jwt' }, {
    iss: providerDid(), sub: config.walletClientId, iat: nowSec(), exp: nowSec() + 3600,
    cnf: { jwk: instance.publicJwk }, wallet_name: 'BTN Open Wallet', wallet_link: config.origin, wallet_level: 'software',
  });
  const pop = instance.signJwt({ typ: 'oauth-client-attestation-pop+jwt' }, { iss: config.walletClientId, aud, jti: randomToken(16), iat: nowSec() }, { kid: false });
  return { 'OAuth-Client-Attestation': att, 'OAuth-Client-Attestation-PoP': pop };
}

// ---------------------------------------------------------------- business wallet unit attestation (WE BUILD BWUA)
// A business wallet runs on a server, so "the device" is a server. WE BUILD therefore splits the wallet unit
// attestation into the wallet instance part (BWIA) and a SERVER KEY ATTESTATION (SKA): which keys belong to this
// wallet unit and how they are protected. Shape follows the OpenID4VCI key attestation (typ key-attestation+jwt).
// Values are stated honestly for this build: software keys, encrypted at rest (AES-256-GCM); production would use an HSM.
export async function walletUnitAttestation(wallet, { nonce = null } = {}) {
  const provider = await getSigner(`${providerDid()}#key-1`);
  const es = await getSigner(await ensureKey(wallet.did, 'ES256', 'wallet', wallet.id));
  const ed = await getSigner(`${wallet.did}#key-1`);
  return provider.signJwt({ typ: 'key-attestation+jwt' }, {
    iss: providerDid(), sub: wallet.did, iat: nowSec(), exp: nowSec() + 86400, ...(nonce ? { nonce } : {}),
    attested_keys: [{ ...es.publicJwk, kid: `${wallet.did}#key-p256` }, { ...ed.publicJwk, kid: `${wallet.did}#key-1` }],
    key_storage: ['iso_18045_basic'], user_authentication: ['iso_18045_basic'],
    wallet_unit: { type: 'business_wallet_unit', name: 'BTN Open Wallet', link: config.origin, wallet_did: wallet.did },
    server_key_attestation: { deployment: 'server', key_protection: 'software, AES-256-GCM encrypted at rest (use an HSM in production)', provider: providerDid() },
  });
}
// The attestation plus a key-binding JWT by the attested P-256 key, for one request (aud, nonce): "<BWUA>~<KB-JWT>"
export async function walletUnitProof(wallet, { aud, nonce }) {
  const bwua = await walletUnitAttestation(wallet);
  const es = await getSigner(await ensureKey(wallet.did, 'ES256', 'wallet', wallet.id));
  return `${bwua}~${es.signJwt({ typ: 'kb+jwt' }, { aud, nonce, iat: nowSec() })}`;
}
