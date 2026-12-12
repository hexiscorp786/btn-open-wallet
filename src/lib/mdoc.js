import crypto from 'node:crypto';
import { Encoder, Tag } from 'cbor-x';
import { b64u } from './util.js';
import { verify as joseVerify, thumbprint } from './jose.js';

// ----------------------------------------------------------------------------
// ISO/IEC 18013-5 mdoc ("mso_mdoc"), as used by EU wallets (HAIP 1.0) and ISO 23220.
//
//   IssuerSigned  = { nameSpaces: { ns: [ #6.24(IssuerSignedItem) ] }, issuerAuth: COSE_Sign1(MSO) }
//   MSO           = { version, digestAlgorithm, valueDigests, deviceKeyInfo, docType, validityInfo, status? }
//   DeviceResponse= { version, documents: [ { docType, issuerSigned, deviceSigned } ], status }
//
// Issuance (OpenID4VCI): the credential is base64url(IssuerSigned).
// Presentation (OpenID4VP 1.0 Annex B.2.6): vp_token is base64url(DeviceResponse), the device signature
// covers a SessionTranscript built from client_id, nonce, response_uri and the verifier's encryption key.
//
// BTN mapping: docType "in.gov.dgft.btn.<Type>.1"; business claims in namespace "in.gov.dgft.btn.1";
// the credential id, issuer DID and registry link in "in.gov.dgft.btn.meta.1" (always disclosed).
// ----------------------------------------------------------------------------

export const MDOC_NS = 'in.gov.dgft.btn.1';
export const META_NS = 'in.gov.dgft.btn.meta.1';
export const doctypeFor = (type) => `in.gov.dgft.btn.${type}.1`;
export const typeFromDoctype = (dt) => { const p = String(dt).split('.'); return p.length > 2 ? p[p.length - 2] : dt; };

const cbor = new Encoder({ useRecords: false, mapsAsObjects: true, tagUint8Array: false, useTag259ForMaps: false, variableMapSize: true });
export const enc = (v) => cbor.encode(v);
export const dec = (b) => cbor.decode(Buffer.from(b));
const tag24 = (bytes) => new Tag(Buffer.from(bytes), 24);
/** ISO 18013-5 SessionTranscriptBytes = #6.24(bstr .cbor SessionTranscript), as other mdoc libraries take it */
export const sessionTranscriptBytes = (transcript) => enc(tag24(enc(transcript)));
const unTag24 = (t) => { if (!(t instanceof Tag) || t.tag !== 24) throw new Error('expected an embedded CBOR item (tag 24)'); return dec(t.value); };
const tdate = (d) => new Tag(new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z'), 0);
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
// maps with integer keys come back with string keys
const g = (m, k) => (m instanceof Map ? m.get(k) : m?.[k] ?? m?.[String(k)]);
const bytes = (v) => (v instanceof Uint8Array ? Buffer.from(v) : null);

// COSE_Key (RFC 9052) for an EC P-256 JWK and back
export const coseKey = (jwk) => new Map([[1, 2], [-1, 1], [-2, b64u.dec(jwk.x)], [-3, b64u.dec(jwk.y)]]);
export const jwkFromCose = (k) => ({ kty: 'EC', crv: 'P-256', x: b64u.enc(bytes(g(k, -2))), y: b64u.enc(bytes(g(k, -3))) });

// COSE_Sign1 with ES256 (alg -7); x5chain (label 33) in the unprotected header
function sign1(payload, signer, { x5c = null, detached = false } = {}) {
  const prot = enc(new Map([[1, -7]]));
  const sig = signer.sign(enc(['Signature1', prot, Buffer.alloc(0), Buffer.from(payload)]));
  const unprot = x5c ? new Map([[33, x5c.length === 1 ? Buffer.from(x5c[0], 'base64') : x5c.map((c) => Buffer.from(c, 'base64'))]]) : new Map();
  return [prot, unprot, detached ? null : Buffer.from(payload), Buffer.from(sig)];
}
function verifySign1(cose, publicJwk, detachedPayload = null) {
  const [prot, , payload, sig] = cose;
  const alg = g(dec(prot), 1);
  if (alg !== -7) throw new Error(`COSE algorithm ${alg} not supported (ES256 only)`);
  const data = enc(['Signature1', Buffer.from(prot), Buffer.alloc(0), Buffer.from(detachedPayload ?? payload)]);
  return joseVerify(publicJwk, data, Buffer.from(sig), 'ES256');
}
export function x5cOf(cose) {
  const v = g(cose[1], 33) ?? g(dec(cose[0]), 33);
  if (!v) return null;
  return [].concat(Array.isArray(v) ? v : [v]).map((c) => Buffer.from(c).toString('base64'));
}

/** Issue an mdoc. claims: business claims; meta: { jti, issuer, credential_registry }. Returns base64url(IssuerSigned). */
export function issueMdoc({ docType, claims, meta = {}, deviceJwk, signer, x5c, validFrom = new Date(), validUntil, status = null }) {
  let digestID = 0;
  const nameSpaces = {};
  const valueDigests = {};
  for (const [ns, values] of [[MDOC_NS, claims], [META_NS, meta]]) {
    nameSpaces[ns] = [];
    valueDigests[ns] = {};
    for (const [elementIdentifier, elementValue] of Object.entries(values)) {
      if (elementValue === undefined) continue;
      const item = tag24(enc({ digestID, random: crypto.randomBytes(16), elementIdentifier, elementValue }));
      nameSpaces[ns].push(item);
      valueDigests[ns][digestID] = sha256(enc(item));
      digestID++;
    }
  }
  // digest map keys are unsigned integers
  const vd = Object.fromEntries(Object.entries(valueDigests).map(([ns, m]) => [ns, new Map(Object.entries(m).map(([k, v]) => [Number(k), v]))]));
  const mso = {
    version: '1.0', digestAlgorithm: 'SHA-256', valueDigests: vd, deviceKeyInfo: { deviceKey: coseKey(deviceJwk) }, docType,
    validityInfo: { signed: tdate(Date.now()), validFrom: tdate(validFrom), validUntil: tdate(validUntil) },
    ...(status ? { status } : {}),
  };
  const issuerAuth = sign1(enc(tag24(enc(mso))), signer, { x5c });
  return b64u.enc(enc({ nameSpaces, issuerAuth }));
}

/** Decode IssuerSigned (base64url or bytes or object) into a readable shape, keeping raw items for digest checks. */
export function parseIssuerSigned(input) {
  const is = typeof input === 'string' ? dec(b64u.dec(input)) : input instanceof Uint8Array ? dec(input) : input;
  if (!is?.issuerAuth || !is?.nameSpaces) throw new Error('not an mdoc (IssuerSigned)');
  const msoTagged = dec(is.issuerAuth[2]);
  const mso = unTag24(msoTagged);
  const nameSpaces = {};
  for (const [ns, items] of Object.entries(is.nameSpaces)) {
    nameSpaces[ns] = items.map((t) => ({ ...unTag24(t), raw: t }));
  }
  return { raw: is, nameSpaces, issuerAuth: is.issuerAuth, mso, docType: mso.docType, x5c: x5cOf(is.issuerAuth) };
}

/** Issuer signature (with the key the caller trusts) + every disclosed item's digest. */
export function checkIssuerSigned(parsed, issuerJwk) {
  const sigOk = verifySign1(parsed.issuerAuth, issuerJwk);
  const bad = [];
  for (const [ns, items] of Object.entries(parsed.nameSpaces)) {
    const digests = g(parsed.mso.valueDigests, ns);
    for (const it of items) {
      const want = g(digests, it.digestID);
      if (!want || !sha256(enc(it.raw)).equals(Buffer.from(want))) bad.push(`${ns}/${it.elementIdentifier}`);
    }
  }
  return { sigOk, digestsOk: bad.length === 0, bad };
}

const dateOf = (v) => (v instanceof Date ? v.toISOString() : v instanceof Tag ? new Date(v.value).toISOString() : v ? new Date(v).toISOString() : null);
export const claimsOf = (parsed) => Object.fromEntries((parsed.nameSpaces[MDOC_NS] || []).map((i) => [i.elementIdentifier, i.elementValue]));
export const metaOf = (parsed) => Object.fromEntries((parsed.nameSpaces[META_NS] || []).map((i) => [i.elementIdentifier, i.elementValue]));
export const validityOf = (parsed) => ({ signed: dateOf(parsed.mso.validityInfo?.signed), validFrom: dateOf(parsed.mso.validityInfo?.validFrom), validUntil: dateOf(parsed.mso.validityInfo?.validUntil) });
export const deviceJwkOf = (parsed) => jwkFromCose(parsed.mso.deviceKeyInfo.deviceKey);

/** OpenID4VP 1.0 (Annex B.2.6.1) SessionTranscript for redirect / direct_post flows. */
export function sessionTranscript({ clientId, nonce, responseUri, encJwk = null }) {
  const tp = encJwk ? b64u.dec(thumbprint(encJwk)) : null;
  const info = enc([clientId, nonce, tp, responseUri]);
  return [null, null, ['OpenID4VPHandover', sha256(info)]];
}
/** Same, for the W3C Digital Credentials API (Annex B.2.6.2). */
export function sessionTranscriptDcApi({ origin, nonce, encJwk = null }) {
  const tp = encJwk ? b64u.dec(thumbprint(encJwk)) : null;
  return [null, null, ['OpenID4VPDCAPIHandover', sha256(enc([origin, nonce, tp]))]];
}

const deviceAuthBytes = (transcript, docType, devNsBytes) => enc(tag24(enc(['DeviceAuthentication', transcript, docType, devNsBytes])));

/** Holder: build a DeviceResponse disclosing only `reveal` (business claims) plus the BTN meta items. */
export function presentMdoc(issuerSignedB64, { reveal, deviceSigner, transcript }) {
  const p = parseIssuerSigned(issuerSignedB64);
  const want = new Set(reveal);
  const nameSpaces = {};
  for (const [ns, items] of Object.entries(p.nameSpaces)) {
    const keep = items.filter((i) => ns === META_NS || want.has(i.elementIdentifier)).map((i) => i.raw);
    if (keep.length) nameSpaces[ns] = keep;
  }
  const devNs = tag24(enc({}));
  // headers decode with string keys; COSE needs integer labels (33 = x5chain) when written again
  const [prot, unprot, payload, sig] = p.issuerAuth;
  const issuerAuth = [prot, unprot instanceof Map ? unprot : new Map(Object.entries(unprot || {}).map(([k, v]) => [/^-?\d+$/.test(k) ? Number(k) : k, v])), payload, sig];
  const deviceSignature = sign1(deviceAuthBytes(transcript, p.docType, devNs), deviceSigner, { detached: true });
  const doc = { docType: p.docType, issuerSigned: { nameSpaces, issuerAuth }, deviceSigned: { nameSpaces: devNs, deviceAuth: { deviceSignature } } };
  return b64u.enc(enc({ version: '1.0', documents: [doc], status: 0 }));
}

/** Verifier: open a DeviceResponse; returns the first document with its device-signature result. */
export function openDeviceResponse(input, { transcript }) {
  const dr = typeof input === 'string' ? dec(b64u.dec(input)) : dec(input);
  if (!dr?.documents?.length) throw new Error(`DeviceResponse has no documents (status ${dr?.status})`);
  const d = dr.documents[0];
  const parsed = parseIssuerSigned(d.issuerSigned);
  if (parsed.docType !== d.docType) throw new Error('docType does not match the signed MSO');
  let deviceOk = false;
  try {
    const sig = d.deviceSigned?.deviceAuth?.deviceSignature;
    if (!sig) throw new Error('no device signature (device MAC is not supported)');
    deviceOk = verifySign1(sig, deviceJwkOf(parsed), deviceAuthBytes(transcript, d.docType, d.deviceSigned.nameSpaces));
  } catch { deviceOk = false; }
  return { parsed, deviceOk };
}

/** Is this string an mdoc (IssuerSigned) or a DeviceResponse? */
export function mdocKind(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]{40,}$/.test(s.trim())) return null;
  try {
    const v = dec(b64u.dec(s.trim()));
    if (v?.issuerAuth && v?.nameSpaces) return 'issuer_signed';
    if (v?.documents && v?.version) return 'device_response';
  } catch { /* not CBOR */ }
  return null;
}
