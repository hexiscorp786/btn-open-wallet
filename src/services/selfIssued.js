import { getSigner } from '../lib/keystore.js';
import { bad, forbidden, nowSec, uuid } from '../lib/util.js';
import { issueSdJwt } from '../lib/sdjwt.js';
import { getType, validateSubject, applyFixedValues } from './credentialTypes.js';
import { storeCredential } from './vault.js';

// ----------------------------------------------------------------------------
// SELF-ISSUED ATTESTATIONS (from WE BUILD: a business may attest some things about itself, e.g. its sites or its
// standard payment terms). Signed by the wallet's own DID and bound to its own key. Verifiers see clearly that it is
// self-issued and not qualified, and only types marked "self_issuable" are accepted this way.
// ----------------------------------------------------------------------------
export async function selfAttest(wallet, actor, member, { type, claims, validityDays = 365 } = {}) {
  if (member.role !== 'owner') throw forbidden('Only an owner can issue a self-attestation for the business');
  const t = await getType(type);
  if (!t) throw bad(`Unknown credential type: ${type}`, 'unknown_type');
  if (!t.self_issuable) throw bad(`${t.display_name} cannot be self-issued. It must come from an issuer the ecosystem trusts.`, 'not_self_issuable');
  const subject = applyFixedValues(t, { ...(claims || {}) });
  delete subject.id;
  const v = validateSubject(t, subject);
  if (!v.ok) throw bad(`Details are not valid: ${v.errors.join('; ')}`, 'schema_failed', { errors: v.errors });
  const signer = await getSigner(`${wallet.did}#key-1`);
  const now = new Date();
  const until = new Date(now.getTime() + Math.min(Math.max(Number(validityDays) || 365, 1), 3 * 365) * 86400000);
  const payload = { '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiableCredential', type], issuer: wallet.did, validFrom: now.toISOString(), validUntil: until.toISOString(),
    iss: wallet.did, jti: `urn:uuid:${uuid()}`, iat: nowSec(), nbf: nowSec(), exp: Math.floor(until.getTime() / 1000), cnf: { kid: `${wallet.did}#key-1`, jwk: signer.publicJwk } };
  const { token } = issueSdJwt({ payload, subject: { id: wallet.did, ...subject }, disclosable: (t.sd_claims || []).filter((n) => n in subject), signer });
  return storeCredential(wallet, actor, token, { source: 'self_issued' });
}
