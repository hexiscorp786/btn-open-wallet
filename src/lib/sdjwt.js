import crypto from 'node:crypto';
import { b64u, sha256b64u, nowSec } from './util.js';
import { parseJwt, verifyJwtSignature } from './crypto.js';
import { dcIn } from './vct.js';

// W3C Verifiable Credentials Data Model 2.0, secured as SD-JWT (selective disclosure).
// Wire format:  <issuer JWT>~<disclosure>~<disclosure>~...~[<key-binding JWT>]

// IETF SD-JWT VC (typ dc+sd-jwt): claims at the top level, `vct` instead of `type`.
export function issueDcSdJwt({ claims, disclosable, signer, header = {}, decoys = 2 }) {
  const disclosures = [];
  const digests = [];
  const plain = {};
  for (const [name, value] of Object.entries(claims)) {
    if (disclosable.includes(name)) {
      const d = b64u.encJson([b64u.enc(crypto.randomBytes(16)), name, value]);
      disclosures.push(d);
      digests.push(sha256b64u(d));
    } else plain[name] = value;
  }
  for (let i = 0; i < decoys; i++) digests.push(b64u.enc(crypto.randomBytes(32)));
  digests.sort();
  const jwt = signer.signJwt({ typ: 'dc+sd-jwt', ...header }, { ...plain, _sd: digests, _sd_alg: 'sha-256' }, { kid: !header.x5c });
  return { token: `${jwt}~${disclosures.join('~')}${disclosures.length ? '~' : ''}`, disclosures };
}

export function issueSdJwt({ payload, subject, disclosable, signer, decoys = 2 }) {
  const disclosures = [];
  const digests = [];
  const plain = {};
  for (const [name, value] of Object.entries(subject)) {
    if (disclosable.includes(name)) {
      const d = b64u.encJson([b64u.enc(crypto.randomBytes(16)), name, value]);
      disclosures.push(d);
      digests.push(sha256b64u(d));
    } else plain[name] = value;
  }
  for (let i = 0; i < decoys; i++) digests.push(b64u.enc(crypto.randomBytes(32)));
  digests.sort();
  const body = {
    ...payload,
    credentialSubject: { ...plain, ...(digests.length ? { _sd: digests } : {}) },
    _sd_alg: 'sha-256',
  };
  const jwt = signer.signJwt({ typ: 'vc+sd-jwt' }, body);
  return { token: `${jwt}~${disclosures.join('~')}${disclosures.length ? '~' : ''}`, disclosures };
}

export function splitSdJwt(token) {
  const parts = String(token).split('~');
  if (parts.length < 2) throw new Error('Not an SD-JWT (missing ~ separators)');
  const jwt = parts[0];
  const last = parts[parts.length - 1];
  const kb = last === '' ? null : last;
  const disclosures = parts.slice(1, parts.length - 1).filter(Boolean);
  return { jwt, disclosures, kb };
}

export function decodeDisclosure(d) {
  const arr = b64u.decJson(d);
  if (!Array.isArray(arr) || arr.length !== 3 || typeof arr[1] !== 'string') throw new Error('Malformed disclosure');
  return { salt: arr[0], name: arr[1], value: arr[2], digest: sha256b64u(d) };
}

// Rebuild the full subject from the signed digests plus the disclosures that were supplied.
export function reconstruct(payload, disclosures) {
  const dc = !payload.credentialSubject; // IETF SD-JWT VC: digests at top level
  const holderObj = dc ? Object.fromEntries(Object.entries(payload).filter(([k]) => !['iss', 'sub', 'iat', 'nbf', 'exp', 'cnf', 'status', 'vct', 'vct#integrity', '_sd_alg', 'jti', 'credential_registry'].includes(k))) : payload.credentialSubject;
  const sd = new Set(holderObj?._sd || []);
  const subject = dc ? Object.fromEntries(Object.entries(holderObj || {}).map(([k, v]) => [dcIn(payload.vct, k), v])) : { ...holderObj };
  delete subject._sd;
  const seen = new Set();
  const names = [];
  for (const d of disclosures) {
    const dec = decodeDisclosure(d);
    if (!sd.has(dec.digest)) throw new Error(`Disclosure for "${dec.name}" does not match any signed digest`);
    if (seen.has(dec.digest)) throw new Error('Duplicate disclosure');
    seen.add(dec.digest);
    const nm = dc ? dcIn(payload.vct, dec.name) : dec.name;
    if (nm in subject) throw new Error(`Claim "${nm}" appears twice`);
    subject[nm] = dec.value;
    names.push(nm);
  }
  return { subject, disclosedNames: names };
}

// Holder creates a presentation: only the chosen claims, bound to this verifier and nonce.
// transactionData: the base64url strings from the OpenID4VP request this presentation authorises (e.g. a financing request).
export function present({ token, reveal, signer, aud, nonce, transactionData = null }) {
  const { jwt, disclosures } = splitSdJwt(token);
  const vct = parseJwt(jwt).payload?.vct;
  const keep = disclosures.filter((d) => reveal.includes(dcIn(vct, decodeDisclosure(d).name)));
  const base = `${jwt}~${keep.join('~')}${keep.length ? '~' : ''}`;
  const kb = signer.signJwt({ typ: 'kb+jwt' }, { iat: nowSec(), aud, nonce, sd_hash: sha256b64u(base),
    ...(transactionData?.length ? { transaction_data_hashes: transactionData.map((t) => sha256b64u(t)), transaction_data_hashes_alg: 'sha-256' } : {}) }, { kid: false });
  return `${base}${kb}`;
}

export function disclosedNames(token) {
  return splitSdJwt(token).disclosures.map((d) => decodeDisclosure(d).name);
}

// Verifies issuer signature, digests and (optionally) the key-binding proof.
// resolveKey(kid) -> publicJwk. Throws on any structural problem; returns details otherwise.
export async function verifySdJwt(token, { resolveKey, expectKb }) {
  const { jwt, disclosures, kb } = splitSdJwt(token);
  const parsed = parseJwt(jwt);
  const out = { parsed, payload: parsed.payload, disclosures, checks: [] };
  const add = (id, label, ok, detail) => out.checks.push({ id, label, ok, detail });

  const kid = parsed.header.kid;
  const dc = parsed.header.typ === 'dc+sd-jwt';
  out.format = dc ? 'dc+sd-jwt' : 'vc+sd-jwt';
  const issuer = dc ? parsed.payload.iss : (typeof parsed.payload.issuer === 'string' ? parsed.payload.issuer : parsed.payload.issuer?.id);
  out.issuer = issuer;
  out.kid = kid;
  if (!['EdDSA', 'ES256'].includes(parsed.header.alg)) throw new Error(`Unsupported signature algorithm ${parsed.header.alg}`);

  // Issuer key: x5c certificate chain (HAIP), or a DID key (kid), or JWT VC Issuer Metadata.
  let pub;
  let via;
  try {
    const r = await resolveKey(kid, { header: parsed.header, iss: issuer });
    pub = r.publicJwk || r;
    via = r.via || 'issuer DID';
  } catch (e) {
    add('issuer_binding', 'Signing key belongs to the stated issuer', false, `Could not resolve issuer key: ${e.message}`);
    return out;
  }
  const idOk = !!issuer && (parsed.header.x5c || !kid || kid.startsWith(`${issuer}#`)) && parsed.payload.iss === issuer;
  add('issuer_binding', 'Signing key belongs to the stated issuer', idOk, idOk ? `${issuer} (key from ${via})` : `kid ${kid} vs issuer ${issuer}`);
  if (!idOk) return out;
  const sigOk = verifyJwtSignature(parsed, pub);
  add('issuer_signature', 'Issuer signature is valid', sigOk, sigOk ? `${parsed.header.alg === 'ES256' ? 'ECDSA P-256' : 'Ed25519'} signature verified (${via})` : 'Signature does not match issuer key');
  if (!sigOk) return out;

  try {
    const { subject, disclosedNames: names } = reconstruct(parsed.payload, disclosures);
    out.subject = subject;
    out.disclosedNames = names;
    add('disclosures', 'Disclosed claims match what the issuer signed', true, `${names.length} claim(s) disclosed`);
  } catch (e) {
    add('disclosures', 'Disclosed claims match what the issuer signed', false, e.message);
    return out;
  }

  if (expectKb) {
    const cnf = parsed.payload.cnf?.jwk;
    if (!cnf) add('holder_binding', 'Presented by the holder it was issued to', false, 'Credential has no holder key (cnf)');
    else if (!kb) add('holder_binding', 'Presented by the holder it was issued to', false, 'No key-binding proof supplied');
    else {
      try {
        const k = parseJwt(kb);
        const base = token.slice(0, token.length - kb.length);
        const okSig = k.header.typ === 'kb+jwt' && verifyJwtSignature(k, cnf);
        const okAud = k.payload.aud === expectKb.aud;
        if (expectKb.transactionData) {
          const want = expectKb.transactionData.map((t) => sha256b64u(t));
          const got = k.payload.transaction_data_hashes || [];
          const okTx = want.length === got.length && want.every((h) => got.includes(h));
          add('transaction_data', 'Holder approved exactly this transaction', okTx, okTx ? `${want.length} transaction(s) signed by the holder` : 'Transaction data hashes are missing or do not match');
        }
        const okNonce = k.payload.nonce === expectKb.nonce;
        const okHash = k.payload.sd_hash === sha256b64u(base);
        const fresh = Math.abs(nowSec() - (k.payload.iat || 0)) < 600;
        const ok = okSig && okAud && okNonce && okHash && fresh;
        add('holder_binding', 'Presented by the holder it was issued to', ok,
          ok ? 'Key-binding proof verified (audience, nonce and content hash match)'
            : `Key-binding failed: ${[!okSig && 'signature', !okAud && 'audience', !okNonce && 'nonce', !okHash && 'content hash', !fresh && 'age'].filter(Boolean).join(', ')}`);
      } catch (e) {
        add('holder_binding', 'Presented by the holder it was issued to', false, e.message);
      }
    }
  }
  out.signatureOk = true;
  return out;
}
