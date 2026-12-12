import { db } from '../db.js';
import { config } from '../config.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { thumbprint } from '../lib/jose.js';
import { resolveKey } from '../lib/did.js';
import { bad, nowSec, sha256b64u } from '../lib/util.js';

// ----------------------------------------------------------------------------
// OAuth 2.0 building blocks used by the OpenID4VCI issuer and the wallet:
//   DPoP (RFC 9449) proof checking, PKCE S256 (RFC 7636),
//   OAuth Client Attestation (draft-ietf-oauth-attestation-based-client-auth) = "wallet attestation".
// ----------------------------------------------------------------------------

export const pkceS256 = (verifier) => sha256b64u(verifier);

// strip query and fragment, as RFC 9449 requires for htu
const htuOf = (u) => { const x = new URL(u); return `${x.origin}${x.pathname}`; };

/**
 * Check a DPoP proof. Returns the JWK thumbprint of the DPoP key.
 * @param {string} proof  value of the DPoP header
 * @param {object} o      { htm, htu, accessToken?, expectJkt? }
 */
export async function verifyDpop(proof, { htm, htu, accessToken, expectJkt }) {
  if (!proof) throw bad('invalid_dpop_proof: DPoP header missing', 'invalid_dpop_proof');
  let p;
  try { p = parseJwt(proof); } catch { throw bad('invalid_dpop_proof: not a JWT', 'invalid_dpop_proof'); }
  const { header, payload } = p;
  if (header.typ !== 'dpop+jwt' || !header.jwk || header.jwk.d) throw bad('invalid_dpop_proof: wrong type or key', 'invalid_dpop_proof');
  if (!verifyJwtSignature(p, header.jwk)) throw bad('invalid_dpop_proof: signature', 'invalid_dpop_proof');
  if (payload.htm !== htm || payload.htu !== htuOf(htu)) throw bad('invalid_dpop_proof: method or URL', 'invalid_dpop_proof');
  if (!payload.jti || Math.abs(nowSec() - (payload.iat || 0)) > 300) throw bad('invalid_dpop_proof: jti or time', 'invalid_dpop_proof');
  if (accessToken && payload.ath !== sha256b64u(accessToken)) throw bad('invalid_dpop_proof: access token hash', 'invalid_dpop_proof');
  const jkt = thumbprint(header.jwk);
  if (expectJkt && jkt !== expectJkt) throw bad('invalid_dpop_proof: not the key the token is bound to', 'invalid_dpop_proof');
  const fresh = await db.one('insert into dpop_jtis(jti) values($1) on conflict do nothing returning jti', [`${jkt}:${payload.jti}`]);
  if (!fresh) throw bad('invalid_dpop_proof: replayed', 'invalid_dpop_proof');
  return jkt;
}

// Wallet side: make a DPoP proof
export function makeDpop(signer, { htm, htu, accessToken, nonce }) {
  return signer.signJwt({ typ: 'dpop+jwt', jwk: signer.publicJwk }, {
    jti: crypto.randomUUID(), htm, htu: htuOf(htu), iat: nowSec(), ...(accessToken ? { ath: sha256b64u(accessToken) } : {}), ...(nonce ? { nonce } : {}),
  }, { kid: false });
}

/**
 * Wallet attestation (OAuth Client Attestation). Returns { attested, provider, clientId } or throws if present but invalid.
 * headers: the request headers (lower-case keys), aud: this authorization server's issuer identifier.
 */
export async function checkClientAttestation(headers, { aud, clientId }) {
  const att = headers['oauth-client-attestation'];
  const pop = headers['oauth-client-attestation-pop'];
  if (!att && !pop) return { attested: false };
  if (!att || !pop) throw bad('invalid_client: attestation and its proof must both be sent', 'invalid_client');
  const a = parseJwt(att);
  if (a.header.typ !== 'oauth-client-attestation+jwt' || !a.header.kid) throw bad('invalid_client: attestation type', 'invalid_client');
  const provider = a.header.kid.split('#')[0];
  if (!config.walletProviders.includes(provider)) throw bad(`invalid_client: wallet provider ${provider} is not trusted`, 'invalid_client');
  const { publicJwk } = await resolveKey(a.header.kid);
  if (!verifyJwtSignature(a, publicJwk) || a.payload.iss !== provider) throw bad('invalid_client: attestation signature', 'invalid_client');
  if ((a.payload.exp || 0) < nowSec()) throw bad('invalid_client: attestation expired', 'invalid_client');
  if (clientId && a.payload.sub !== clientId) throw bad('invalid_client: attestation is for another client', 'invalid_client');
  const q = parseJwt(pop);
  const cnf = a.payload.cnf?.jwk;
  if (q.header.typ !== 'oauth-client-attestation-pop+jwt' || !cnf || !verifyJwtSignature(q, cnf)) throw bad('invalid_client: attestation proof signature', 'invalid_client');
  if (q.payload.iss !== a.payload.sub || q.payload.aud !== aud || Math.abs(nowSec() - (q.payload.iat || 0)) > 300 || !q.payload.jti) throw bad('invalid_client: attestation proof claims', 'invalid_client');
  const fresh = await db.one('insert into dpop_jtis(jti) values($1) on conflict do nothing returning jti', [`att:${q.payload.jti}`]);
  if (!fresh) throw bad('invalid_client: attestation proof replayed', 'invalid_client');
  return { attested: true, provider, clientId: a.payload.sub, walletName: a.payload.wallet_name, level: a.payload.wallet_level };
}
