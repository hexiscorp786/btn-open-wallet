import { db } from '../db.js';
import { decrypt } from '../lib/crypto.js';
import { getSigner } from '../lib/keystore.js';
import { present as sdPresent } from '../lib/sdjwt.js';
import { vpJwt, vpLdp, SD_FORMATS } from '../lib/formats.js';
import { presentMdoc, sessionTranscript, sessionTranscriptDcApi } from '../lib/mdoc.js';

// ----------------------------------------------------------------------------
// Build one presentation of a stored credential, in the right form for its format:
//   SD-JWT (vc+sd-jwt, dc+sd-jwt): only the chosen disclosures + key-binding JWT (aud, nonce, transaction data)
//   jwt_vc_json: VP JWT signed by the holder        ldp_vc: VP with a Data Integrity proof by the holder
//   mso_mdoc: ISO DeviceResponse with only the chosen elements, device-signed over the OpenID4VP session transcript
// Batch copies (from batch issuance) are used in turn, so two verifiers do not see the same signature.
// ----------------------------------------------------------------------------
export async function buildPresentation(row, claims, sdClaims, { reveal = [], aud, nonce, transactionData = null, responseUri = null, encJwk = null, dcApiOrigin = null }) {
  const format = row.format || 'vc+sd-jwt';
  const signer = await getSigner(row.holder_did_url);
  const holder = row.holder_did_url.split('#')[0];
  if (SD_FORMATS.includes(format)) {
    const copies = [row.raw_enc, ...(row.batch_enc || [])];
    const pick = copies[(row.batch_used || 0) % copies.length];
    if (copies.length > 1) await db.query('update credentials set batch_used=batch_used+1 where id=$1', [row.id]);
    const vp = sdPresent({ token: decrypt(pick), reveal, signer, aud, nonce, transactionData });
    const shown = [...new Set([...Object.keys(claims).filter((k) => !sdClaims.includes(k) && k !== 'id'), ...reveal])];
    return { vp, shown, format, selective: true };
  }
  if (transactionData?.length) throw new Error(`Transaction data can only be signed with an SD-JWT credential, not ${format}`);
  if (format === 'mso_mdoc') {
    const copies = [row.raw_enc, ...(row.batch_enc || [])];
    const pick = copies[(row.batch_used || 0) % copies.length];
    if (copies.length > 1) await db.query('update credentials set batch_used=batch_used+1 where id=$1', [row.id]);
    const transcript = dcApiOrigin ? sessionTranscriptDcApi({ origin: dcApiOrigin, nonce, encJwk }) : sessionTranscript({ clientId: aud, nonce, responseUri, encJwk });
    const vp = presentMdoc(decrypt(pick), { reveal, deviceSigner: signer, transcript });
    return { vp, shown: reveal, format, selective: true };
  }
  const raw = decrypt(row.raw_enc);
  const vp = format === 'ldp_vc' ? vpLdp(JSON.parse(raw), signer, { holder, aud, nonce }) : vpJwt(raw, signer, { holder, aud, nonce });
  return { vp, shown: Object.keys(claims).filter((k) => k !== 'id'), format, selective: false };
}
