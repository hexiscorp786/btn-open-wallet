import { typeForVct } from '../lib/vct.js';
import { verifySdJwt } from '../lib/sdjwt.js';
import { pqVerifyDetached, pqRequired } from '../lib/pq.js';
import { parseJwt, verifyJwtSignature } from '../lib/crypto.js';
import { resolveKey } from '../lib/did.js';
import { getJson, request as httpRequest } from '../lib/safefetch.js';
import { detectFormat, resolveIssuerKey, verifyProofs, openVp, tslRead, anchorDigest, anchorMessage } from '../lib/formats.js';
import { decodeList, getBit } from '../lib/statuslist.js';
import { isTrusted } from './trust.js';
import { getType, validateSubject } from './credentialTypes.js';
import * as mdoc from '../lib/mdoc.js';
import { b64u, sha256 } from '../lib/util.js';

const listCache = new Map();

async function fetchStatusList(url, issuer) {
  const hit = listCache.get(url);
  if (hit && Date.now() - hit.at < 30000) return hit.bits;
  const r = await getJson(url);
  const token = typeof r === 'string' ? r : r.token || r.jwt;
  if (!token) throw new Error('Status list response has no token');
  const parsed = parseJwt(token);
  if (parsed.payload.issuer !== issuer) throw new Error('Status list is not issued by the credential issuer');
  const pub = await resolveKey(parsed.header.kid);
  if (!parsed.header.kid.startsWith(`${issuer}#`) || !verifyJwtSignature(parsed, pub.publicJwk)) throw new Error('Status list signature invalid');
  const subj = parsed.payload.credentialSubject;
  const bits = { bits: decodeList(subj.encodedList), purpose: subj.statusPurpose };
  listCache.set(url, { at: Date.now(), bits });
  return bits;
}
export const clearStatusCache = () => listCache.clear();

async function fetchTokenStatus(uri, idx, issuer, fresh = false) {
  let hit = listCache.get(`tsl:${uri}`);
  if (!hit || fresh || Date.now() - hit.at > 30000) {
    const r = await httpRequest(uri, { headers: { accept: 'application/statuslist+jwt' } });
    if (r.status !== 200) throw new Error(`status list returned ${r.status}`);
    const p = parseJwt(r.text.trim());
    if (p.header.typ !== 'statuslist+jwt' || p.payload.sub !== uri) throw new Error('not a Token Status List for this URI');
    if (p.payload.exp && p.payload.exp < Date.now() / 1000) throw new Error('status list token has expired');
    const { publicJwk } = await resolveIssuerKey(p.header.kid, { header: p.header, iss: p.payload.iss || issuer });
    if ((p.payload.iss && p.payload.iss !== issuer) || !verifyJwtSignature(p, publicJwk)) throw new Error('status list not signed by the credential issuer');
    hit = { at: Date.now(), list: p.payload.status_list };
    listCache.set(`tsl:${uri}`, hit);
  }
  try { return tslRead(hit.list.lst, hit.list.bits, Number(idx)); } catch (e) {
    // the cached list was made before this credential was issued: fetch it again once
    if (!fresh && /out of range/.test(e.message)) return fetchTokenStatus(uri, idx, issuer, true);
    throw e;
  }
}

// ---- format-specific signature checks; each returns the common shape used below ----
async function verifyJwtVc(token) {
  const p = parseJwt(token);
  const out = { format: 'jwt_vc_json', payload: p.payload, checks: [], issuer: typeof p.payload.issuer === 'string' ? p.payload.issuer : p.payload.issuer?.id, kid: p.header.kid };
  try {
    const { publicJwk, via } = await resolveIssuerKey(p.header.kid, { header: p.header, iss: out.issuer });
    const idOk = !!out.issuer && (p.header.x5c || p.header.kid?.startsWith(`${out.issuer}#`));
    out.checks.push({ id: 'issuer_binding', label: 'Signing key belongs to the stated issuer', ok: !!idOk, detail: idOk ? `${out.issuer} (${via})` : 'key is not the issuer\'s' });
    const ok = idOk && verifyJwtSignature(p, publicJwk);
    out.checks.push({ id: 'issuer_signature', label: 'Issuer signature is valid', ok, detail: ok ? `${p.header.alg} JOSE signature verified (VC-JOSE-COSE)` : 'Signature does not match issuer key' });
    out.signatureOk = ok;
  } catch (e) { out.checks.push({ id: 'issuer_signature', label: 'Issuer signature is valid', ok: false, detail: e.message }); }
  out.subject = { ...(p.payload.credentialSubject || {}) };
  out.disclosedNames = Object.keys(out.subject).filter((k) => k !== 'id');
  return out;
}
async function verifyLdpVc(doc) {
  const issuer = typeof doc.issuer === 'string' ? doc.issuer : doc.issuer?.id;
  const out = { format: 'ldp_vc', payload: doc, checks: [], issuer, kid: [].concat(doc.proof || [])[0]?.verificationMethod };
  const r = await verifyProofs(doc, { proofPurpose: 'assertionMethod', controller: issuer });
  out.checks.push({ id: 'issuer_binding', label: 'Signing key belongs to the stated issuer', ok: r.results.every((x) => x.verificationMethod?.startsWith(`${issuer}#`)), detail: issuer });
  out.checks.push({ id: 'issuer_signature', label: 'Issuer signature is valid', ok: r.ok, detail: r.results.map((x) => x.detail).join('; ') });
  if (r.results.length > 1) out.checks.push({ id: 'hybrid', label: 'Post-quantum hybrid proof set', ok: r.ok, detail: `Proof set: ${r.results.map((x) => x.cryptosuite).join(' + ')}` });
  out.signatureOk = r.ok;
  out.subject = { ...(doc.credentialSubject || {}) };
  out.disclosedNames = Object.keys(out.subject).filter((k) => k !== 'id');
  return out;
}

// ISO mdoc: issuer key from the x5chain (and, when the issuer is a DID, its P-256 key must be the certified key)
async function verifyMdoc(parsed) {
  const meta = mdoc.metaOf(parsed);
  const issuer = meta.issuer || null;
  const out = { format: 'mso_mdoc', checks: [], issuer, kid: null };
  const type = mdoc.typeFromDoctype(parsed.docType);
  const val = mdoc.validityOf(parsed);
  out.payload = { type: ['VerifiableCredential', type], docType: parsed.docType, jti: meta.jti, iss: issuer, validFrom: val.validFrom, validUntil: val.validUntil,
    ...(parsed.mso.status ? { status: parsed.mso.status } : {}), ...(meta.credential_registry ? { credential_registry: meta.credential_registry } : {}), cnf: { jwk: mdoc.deviceJwkOf(parsed) } };
  try {
    if (!parsed.x5c) throw new Error('issuerAuth has no x5chain');
    const { publicJwk, via } = await resolveIssuerKey(null, { header: { x5c: parsed.x5c }, iss: issuer });
    out.checks.push({ id: 'issuer_binding', label: 'Signing key belongs to the stated issuer', ok: !!issuer, detail: issuer ? `${issuer} (${via})` : 'mdoc names no BTN issuer' });
    const r = mdoc.checkIssuerSigned(parsed, publicJwk);
    const ok = !!issuer && r.sigOk && r.digestsOk;
    out.checks.push({ id: 'issuer_signature', label: 'Issuer signature is valid', ok, detail: ok ? 'ISO 18013-5 MSO signature (COSE ES256) and value digests verified' : !r.sigOk ? 'MSO signature invalid' : `Digest mismatch: ${r.bad.join(', ')}` });
    out.signatureOk = ok;
  } catch (e) { out.checks.push({ id: 'issuer_signature', label: 'Issuer signature is valid', ok: false, detail: e.message }); }
  out.subject = mdoc.claimsOf(parsed);
  out.disclosedNames = Object.keys(out.subject);
  return out;
}

/** Signature, structure and holder-binding checks for any supported format. */
export async function verifyCore(input, { expectKb = null } = {}) {
  if (typeof input === 'string') input = input.trim();
  let fmt = detectFormat(input);
  if (typeof input === 'string' && input.trim().startsWith('{')) input = JSON.parse(input);
  if (fmt === 'vc+sd-jwt' || fmt === 'dc+sd-jwt') {
    const v = await verifySdJwt(input, { resolveKey: (kid, o) => resolveIssuerKey(kid, o), expectKb });
    return { ...v, format: v.format || fmt, holderDid: v.payload?.cnf?.kid || null, holderJwk: v.payload?.cnf?.jwk || null, anchorDigest: anchorDigest(fmt, input) };
  }
  if (fmt === 'mso_mdoc' || fmt === 'mdoc_device_response') {
    if (fmt === 'mso_mdoc') {
      const v = await verifyMdoc(mdoc.parseIssuerSigned(input));
      v.anchorDigest = anchorDigest('mso_mdoc', input);
      if (expectKb) v.checks.push({ id: 'holder_binding', label: 'Presented by the holder it was issued to', ok: false, detail: 'A bare mdoc was sent instead of a DeviceResponse' }), (v.signatureOk = false);
      return { ...v, holderDid: null, holderJwk: v.payload.cnf.jwk };
    }
    if (!expectKb) throw new Error('A DeviceResponse needs the session details (client_id, nonce, response_uri) to check');
    const transcript = expectKb.dcApiOrigin ? mdoc.sessionTranscriptDcApi({ origin: expectKb.dcApiOrigin, nonce: expectKb.nonce, encJwk: expectKb.encJwk })
      : mdoc.sessionTranscript({ clientId: expectKb.aud, nonce: expectKb.nonce, responseUri: expectKb.responseUri, encJwk: expectKb.encJwk });
    const { parsed, deviceOk } = mdoc.openDeviceResponse(input, { transcript });
    const v = await verifyMdoc(parsed);
    v.anchorDigest = b64u.enc(sha256(Buffer.from(parsed.issuerAuth[2])));
    v.checks.push({ id: 'holder_binding', label: 'Presented by the holder it was issued to', ok: deviceOk, detail: deviceOk ? 'Device signature over the OpenID4VP session transcript (client_id, nonce, response_uri) verified' : 'Device signature or session transcript does not match' });
    v.signatureOk = v.signatureOk && deviceOk;
    return { ...v, holderDid: null, holderJwk: v.payload.cnf.jwk };
  }
  let holderChecks = [];
  let holder = null;
  if (fmt === 'jwt_vp_json' || fmt === 'ldp_vp') {
    if (!expectKb) throw new Error('A presentation needs an audience and nonce to check');
    const vp = await openVp(input, expectKb);
    holderChecks = vp.checks;
    holder = vp.holder;
    input = vp.credential;
    fmt = detectFormat(input);
    if (!input) throw new Error('The presentation contains no credential');
  } else if (expectKb) {
    holderChecks = [{ id: 'holder_binding', label: 'Presented by the holder it was issued to', ok: false, detail: 'A bare credential was sent instead of a presentation' }];
  }
  const v = fmt === 'ldp_vc' ? await verifyLdpVc(input) : await verifyJwtVc(input);
  try { v.anchorDigest = anchorDigest(fmt === 'ldp_vc' ? 'ldp_vc' : 'jwt_vc_json', input); } catch { /* no anchor */ }
  if (holder) {
    const subj = v.subject?.id;
    const same = !!subj && (subj === holder || subj.startsWith(`${holder}:users:`) || holder.startsWith(`${subj}:users:`));
    holderChecks.push({ id: 'holder_subject', label: 'Credential is about the presenter', ok: same, detail: same ? `Subject ${subj}` : `Subject ${subj} is not the presenter ${holder}` });
  }
  v.checks.push(...holderChecks);
  v.holderDid = holder;
  v.signatureOk = v.signatureOk && holderChecks.every((c) => c.ok);
  return v;
}

// Looks at every status mechanism the credential declares.
// Returns { state, checks[], registry } where state is active | revoked | suspended | superseded | unknown
export async function checkStatus(payload, issuer, anchor = null) {
  const entries = [].concat(payload.credentialStatus || []);
  if (payload.status?.status_list) entries.unshift({ type: 'TokenStatusList', uri: payload.status.status_list.uri, idx: payload.status.status_list.idx });
  if (payload.credential_registry) entries.push({ type: 'CredentialRegistryEntry', id: payload.credential_registry });
  const checks = [];
  let state = 'active';
  let registry = null;
  let unknown = false;
  for (const e of entries) {
    try {
      if (e.type === 'BitstringStatusListEntry') {
        const { bits } = await fetchStatusList(e.statusListCredential, issuer);
        const set = getBit(bits, Number(e.statusListIndex));
        const purpose = e.statusPurpose;
        checks.push({ id: `status_${purpose}`, label: purpose === 'revocation' ? 'Not revoked' : 'Not suspended', ok: !set,
          detail: set ? `Marked ${purpose === 'revocation' ? 'revoked' : 'suspended'} by the issuer` : `Status list bit ${e.statusListIndex} is clear` });
        if (set && purpose === 'revocation') state = 'revoked';
        else if (set && purpose === 'suspension' && state === 'active') state = 'suspended';
      } else if (e.type === 'TokenStatusList') {
        // IETF Token Status List (used by SD-JWT VC): 0 valid, 1 invalid, 2 suspended
        const v = await fetchTokenStatus(e.uri, e.idx, issuer);
        const label = { 0: 'valid', 1: 'revoked', 2: 'suspended' }[v] || `status ${v}`;
        checks.push({ id: 'status_tsl', label: 'Not revoked or suspended (Token Status List)', ok: v === 0, detail: `Token Status List entry ${e.idx}: ${label}` });
        if (v === 1) state = 'revoked';
        else if (v === 2 && state === 'active') state = 'suspended';
      } else if (e.type === 'CredentialRegistryEntry') {
        registry = await getJson(e.id);
        const superseded = registry.status === 'superseded';
        checks.push({ id: 'registry', label: 'Current version at the issuer', ok: !superseded && registry.status !== 'revoked',
          detail: superseded ? `Replaced by a newer version (${registry.supersededBy})` : `Issuer registry says: ${registry.status}` });
        if (superseded && state === 'active') state = 'superseded';
        if (registry.status === 'revoked') state = 'revoked';
        if (registry.status === 'suspended' && state === 'active') state = 'suspended';
        // quantum-safe anchor: the issuer's ML-DSA signature over this credential's digest (still valid if elliptic curves fall)
        if (registry.pqAnchor && anchor) {
          const a = registry.pqAnchor;
          const listed = (a.digests || []).includes(anchor);
          const sigOk = listed && (await pqVerifyDetached(a, anchorMessage(registry.jti, a.digests), { expectDid: issuer })).ok;
          checks.push({ id: 'pq_anchor', label: 'Quantum-safe anchor at the issuer', ok: listed && sigOk, detail: !listed ? 'This credential is not the one the issuer anchored' : sigOk ? `${a.alg} (FIPS 204) signature over this credential's fingerprint` : `${a.alg} anchor signature invalid` });
        } else if (pqRequired() && anchor) {
          checks.push({ id: 'pq_anchor', label: 'Quantum-safe anchor at the issuer', ok: false, detail: 'The issuer published no post-quantum anchor (required by policy)' });
        }
      }
    } catch (err) {
      unknown = true;
      checks.push({ id: 'status_unreachable', label: 'Status could be checked', ok: false, detail: `${e.type}: ${err.message}` });
    }
  }
  if (!entries.length) checks.push({ id: 'status_none', label: 'Status mechanism', ok: true, warn: true, detail: 'Credential declares no status list; revocation cannot be checked' });
  return { state: unknown && state === 'active' ? 'unknown' : state, checks, registry };
}

export function credentialType(payload) {
  if (payload.vct) return typeForVct(payload.vct);
  const t = [].concat(payload.type || []).filter((x) => x !== 'VerifiableCredential');
  return t[t.length - 1] || null;
}
const toIso = (sec) => (sec ? new Date(sec * 1000).toISOString() : null);

// The single verification pipeline used by the wallet (on receipt and on refresh)
// and by the verifier kit (on presentation). Works for every supported format.
export async function verifyCredential(token, opts = {}) {
  const { expectKb = null, doStatus = true, allowUntrusted = false, partial = false, strictStatus = true } = opts;
  const res = { ok: false, checks: [], status: 'invalid' };
  let v;
  try {
    v = await verifyCore(token, { expectKb });
  } catch (e) {
    res.checks.push({ id: 'format', label: 'Credential is well formed', ok: false, detail: e.message });
    return res;
  }
  res.format = v.format;
  res.checks.push(...v.checks);
  res.payload = v.payload;
  res.issuer = v.issuer;
  res.subject = v.subject;
  res.disclosedNames = v.disclosedNames;
  res.kid = v.kid;
  if (!v.signatureOk || !v.subject) {
    res.type = v.payload ? credentialType(v.payload) : null;
    return res;
  }

  const type = credentialType(v.payload);
  res.type = type;
  res.jti = v.payload.jti;
  res.holderDid = v.holderDid || v.payload.cnf?.kid || v.subject?.id || null;
  res.validFrom = v.payload.validFrom || toIso(v.payload.nbf) || null;
  res.validUntil = v.payload.validUntil || toIso(v.payload.exp) || null;
  const now = Date.now();
  const notYet = res.validFrom && Date.parse(res.validFrom) > now + 60000;
  const expired = res.validUntil && Date.parse(res.validUntil) < now;
  res.checks.push({ id: 'validity', label: 'Within its validity period', ok: !notYet && !expired,
    detail: expired ? `Expired on ${res.validUntil}` : notYet ? `Not valid before ${res.validFrom}` : `Valid ${res.validFrom?.slice(0, 10) || ''} to ${res.validUntil?.slice(0, 10) || 'no end date'}` });

  const typeRow = type ? await getType(type) : null;
  res.typeRow = typeRow;
  if (typeRow) {
    const s = validateSubject(typeRow, v.subject, { partial });
    res.checks.push({ id: 'schema', label: 'Matches the registered schema', ok: s.ok, detail: s.ok ? `${typeRow.display_name} schema` : s.errors.join('; ') });
  } else {
    res.checks.push({ id: 'schema', label: 'Matches the registered schema', ok: false, detail: `Credential type ${type} is not registered` });
  }

  const trust = await isTrusted(v.issuer, type);
  res.trust = trust;
  // self-issued attestation (WE BUILD): the business vouches for itself. Allowed for some types, never "qualified".
  const entityOf = (d) => String(d || '').split('#')[0].split(':users:')[0];
  res.selfIssued = !!res.holderDid && entityOf(res.holderDid) === entityOf(v.issuer);
  const selfOk = res.selfIssued && !!typeRow?.self_issuable;
  if (res.selfIssued) res.checks.push({ id: 'self_issued', label: 'Who vouches for it', ok: selfOk, warn: selfOk,
    detail: selfOk ? 'Self-issued: the business states this about itself. It is not a qualified or third-party attestation.' : `${type} cannot be self-issued` });
  res.checks.push({ id: 'trust', label: 'Issuer is trusted for this credential type', ok: trust.trusted || allowUntrusted || selfOk, warn: !trust.trusted && (allowUntrusted || selfOk),
    detail: trust.trusted ? `${trust.name || v.issuer} is listed in the trust registry` : selfOk ? 'Self-issued, so not in the trust registry' : `Issuer is not trusted for ${type} (${trust.status || trust.error || 'not listed'})` });

  let status = { state: 'active', checks: [] };
  if (doStatus) {
    status = await checkStatus(v.payload, v.issuer, v.anchorDigest || null);
    for (const c of status.checks) {
      if (c.id === 'status_unreachable' && !strictStatus) c.ok = true, (c.warn = true);
      res.checks.push(c);
    }
  }
  res.registry = status.registry;
  res.statusState = status.state;

  const hardFail = res.checks.some((c) => !c.ok);
  res.ok = !hardFail;
  if (!v.signatureOk) res.status = 'invalid';
  else if (expired) res.status = 'expired';
  else if (status.state === 'revoked') res.status = 'revoked';
  else if (status.state === 'suspended') res.status = 'suspended';
  else if (status.state === 'superseded') res.status = 'superseded';
  else if (!trust.trusted && !selfOk) res.status = 'untrusted';
  else if (hardFail) res.status = 'invalid';
  else res.status = 'valid';
  return res;
}
