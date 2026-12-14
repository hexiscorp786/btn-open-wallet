import { config } from '../config.js';
import { b64u } from './util.js';
import { verify as joseVerify, PQ_ALGS, setExperimental } from './jose.js';
import { ensureKey, getSigner } from './keystore.js';
import { resolveKey } from './did.js';

// ----------------------------------------------------------------------------
// Post-quantum companion signatures ("hybrid" JWTs), RFC 7515 compatible.
//
// BTN keeps its classical compact JWT (EdDSA / ES256) so every existing verifier keeps working, and adds a second
// signature over the SAME payload segment with ML-DSA-65 (FIPS 204; ML-DSA-44/87, any SLH-DSA set or FN-DSA can be chosen):
//
//   companion = { protected: b64u({ alg: "ML-DSA-65", kid, typ }), signature: b64u(sig over `${protected}.${payloadB64}`) }
//
// The compact JWT and its companion together are a valid RFC 7515 *General JSON* JWS with two signatures
// (see toGeneralJws). An attacker who later breaks elliptic curves with a quantum computer still cannot forge the
// ML-DSA signature, so receipts, events and anchors signed today stay trustworthy ("harvest now, forge later").
// ----------------------------------------------------------------------------

setExperimental(config.pqExperimental); // FN-DSA (draft FIPS 206) stays refused unless PQ_EXPERIMENTAL=true

const standardOf = (alg) => (alg.startsWith('ML-DSA') ? 'FIPS 204' : alg.startsWith('SLH-DSA') ? 'FIPS 205' : alg.startsWith('FN-DSA') ? 'draft FIPS 206' : 'post-quantum');
export const pqEnabled = () => config.cryptoPolicy !== 'classic';
export const pqRequired = () => config.cryptoPolicy === 'pq-required';

/** Make the companion signature for a compact JWT signed by `did`. Returns null when the policy is classic. */
export async function companion(jwt, did, alg = config.pqAlg) {
  if (!pqEnabled()) return null;
  const [h, p] = String(jwt).split('.');
  const typ = b64u.decJson(h).typ;
  const kid = await ensureKey(did, alg);
  const signer = await getSigner(kid);
  const prot = b64u.encJson({ alg, kid, ...(typ ? { typ } : {}) });
  return { protected: prot, signature: b64u.enc(signer.sign(`${prot}.${p}`)) };
}

/** Same, with a signer already loaded (for use inside a database transaction). */
export function companionWith(pqSigner, jwt) {
  if (!pqSigner) return null;
  const [h, p] = String(jwt).split('.');
  const typ = b64u.decJson(h).typ;
  const prot = b64u.encJson({ alg: pqSigner.alg, kid: pqSigner.kid, ...(typ ? { typ } : {}) });
  return { protected: prot, signature: b64u.enc(pqSigner.sign(`${prot}.${p}`)) };
}
export async function pqSignerFor(did) { return pqEnabled() ? getSigner(await ensureKey(did, config.pqAlg)) : null; }

/** Sign a JWT the classical way and add the companion: { jwt, pq }. */
export async function hybridSignJwt(did, header, payload, { keyId = 'key-1' } = {}) {
  const jwt = (await getSigner(`${did}#${keyId}`)).signJwt(header, payload);
  return { jwt, pq: await companion(jwt, did) };
}

/**
 * Check a companion. The signer must be the same DID as the classical signature.
 * Returns { present, ok, alg, kid, detail }. With pq-required, a missing companion is not ok.
 */
export async function verifyCompanion(jwt, comp, { expectDid } = {}) {
  if (!comp) return { present: false, ok: !pqRequired(), detail: pqRequired() ? 'No post-quantum signature (required by policy)' : 'No post-quantum signature (classical only)' };
  try {
    const [h, p] = String(jwt).split('.');
    const ph = b64u.decJson(comp.protected);
    if (!PQ_ALGS.includes(ph.alg)) throw new Error(`algorithm ${ph.alg} is not post-quantum`);
    const classicKid = b64u.decJson(h).kid;
    const did = String(ph.kid).split('#')[0];
    if (expectDid && did !== expectDid) throw new Error('signed by a different party');
    if (classicKid && classicKid.split('#')[0] !== did) throw new Error('not the same signer as the classical signature');
    const { publicJwk } = await resolveKey(ph.kid);
    if (publicJwk.alg !== ph.alg) throw new Error('key type does not match');
    const ok = joseVerify(publicJwk, `${comp.protected}.${p}`, b64u.dec(comp.signature), ph.alg);
    return { present: true, ok, alg: ph.alg, kid: ph.kid, detail: ok ? `${ph.alg} (${standardOf(ph.alg)}) post-quantum signature verified` : `${ph.alg} signature invalid` };
  } catch (e) {
    return { present: true, ok: false, detail: `Post-quantum signature not valid: ${e.message}` };
  }
}

/** The pair as one RFC 7515 General JSON JWS. */
export function toGeneralJws(jwt, comps = []) {
  const [h, p, s] = String(jwt).split('.');
  return { payload: p, signatures: [{ protected: h, signature: s }, ...comps.filter(Boolean)] };
}

/** Detached signature over arbitrary bytes (anchors, checkpoints, webhooks). */
export async function pqSignDetached(did, data, alg = config.pqAlg) {
  const kid = await ensureKey(did, alg);
  return { alg, kid, sig: b64u.enc((await getSigner(kid)).sign(data)) };
}
export async function pqVerifyDetached(sigObj, data, { expectDid } = {}) {
  try {
    if (!sigObj || !PQ_ALGS.includes(sigObj.alg)) throw new Error('not a post-quantum signature');
    if (expectDid && String(sigObj.kid).split('#')[0] !== expectDid) throw new Error('signed by a different party');
    const { publicJwk } = await resolveKey(sigObj.kid);
    if (publicJwk.alg !== sigObj.alg) throw new Error('key type does not match');
    const ok = joseVerify(publicJwk, data, b64u.dec(sigObj.sig), sigObj.alg);
    return { ok, detail: ok ? `${sigObj.alg} post-quantum signature verified` : `${sigObj.alg} signature invalid` };
  } catch (e) { return { ok: false, detail: e.message }; }
}
