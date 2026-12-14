import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import * as jose from '../src/lib/jose.js';
import { signJws, jweEncrypt, jweDecrypt, generateKey, verify, KEM_ALGS, PQ_ALGS, setExperimental, registerAlgorithm } from '../src/lib/jose.js';
import { ALGORITHMS, JURISDICTIONS, PROFILES, resolveProfile, coverage, checkProfile, evalNeed, pickTlsGroups, algorithm, SLH_DSA_SETS, ML_DSA_SETS } from '../src/lib/pqSuites.js';

const FULL = process.env.PQ_FULL_TESTS === '1'; // the slow SLH-DSA "s" sets (seconds each)
const sigOk = (alg) => {
  const k = generateKey(alg);
  const jws = signJws({ typ: 'JWT' }, { a: 1 }, k.privateJwk);
  const [h, p, s] = jws.split('.');
  const sig = Buffer.from(s, 'base64url');
  return { good: verify(k.publicJwk, `${h}.${p}`, sig, alg), bad: verify(k.publicJwk, `${h}.${p}x`, sig, alg), header: JSON.parse(Buffer.from(h, 'base64url').toString()) };
};

test('FIPS 204 ML-DSA-44, -65 and -87 and FIPS 205 SLH-DSA (all fast sets, plus -128s) sign and verify; a changed message fails', () => {
  const sets = [...ML_DSA_SETS, ...SLH_DSA_SETS.filter((a) => a.endsWith('f') || a === 'SLH-DSA-SHA2-128s' || FULL)];
  assert.ok(sets.length >= 10);
  for (const alg of sets) { const r = sigOk(alg); assert.equal(r.header.alg, alg); assert.equal(r.good, true, alg); assert.equal(r.bad, false, alg); }
});

test('FIPS 205 has all 12 parameter sets registered, with the names of draft-ietf-cose-sphincs-plus', () => {
  assert.equal(SLH_DSA_SETS.length, 12);
  for (const a of SLH_DSA_SETS) assert.ok(PQ_ALGS.includes(a), a);
  assert.deepEqual(new Set(SLH_DSA_SETS.map((a) => algorithm(a).level)), new Set([1, 3, 5]));
});

test('FIPS 203 ML-KEM-512/768/1024 and the hybrids X-Wing, ML-KEM-768-P256, ML-KEM-1024-P384: JWE round trip with both AES sizes; wrong key and tampering fail', () => {
  assert.deepEqual([...KEM_ALGS].sort(), ['ML-KEM-1024', 'ML-KEM-1024-P384', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-768-P256', 'X-Wing']);
  for (const alg of KEM_ALGS) for (const enc of ['A128GCM', 'A256GCM']) {
    const k = generateKey(alg);
    assert.equal(k.publicJwk.use, 'enc');
    const jwe = jweEncrypt({ hello: alg }, k.publicJwk, { enc, kid: 'k1', apu: 'a', apv: 'b' });
    const r = jweDecrypt(jwe, k.privateJwk);
    assert.equal(r.header.alg, alg); assert.equal(JSON.parse(r.plaintext).hello, alg);
    assert.throws(() => jweDecrypt(jwe, generateKey(alg).privateJwk), `${alg}: wrong key`);
    const t = jwe.split('.'); t[3] = Buffer.from('tampered!').toString('base64url');
    assert.throws(() => jweDecrypt(t.join('.'), k.privateJwk), `${alg}: tampered`);
  }
  // a key for one KEM cannot open another KEM's ciphertext
  const a = generateKey('ML-KEM-768'); const b = generateKey('ML-KEM-1024');
  assert.throws(() => jweDecrypt(jweEncrypt('x', a.publicJwk), b.privateJwk));
});

test('FN-DSA (Falcon, FIPS 206 still a draft) is refused unless explicitly enabled', () => {
  setExperimental(false);
  assert.throws(() => generateKey('FN-DSA-512'), /experimental/);
  setExperimental(true);
  try { const r = sigOk('FN-DSA-512'); assert.equal(r.good, true); assert.equal(r.bad, false); } finally { setExperimental(false); }
  const k = (() => { setExperimental(true); try { return generateKey('FN-DSA-512'); } finally { setExperimental(false); } })();
  const s = (() => { setExperimental(true); try { return signJws({}, { a: 1 }, k.privateJwk); } finally { setExperimental(false); } })();
  const [h, p, g] = s.split('.');
  assert.equal(verify(k.publicJwk, `${h}.${p}`, Buffer.from(g, 'base64url'), 'FN-DSA-512'), false, 'a disabled algorithm never verifies');
});

test('registerAlgorithm plugs in an algorithm BTN does not ship (a KpqC scheme, say); bad registrations are refused', () => {
  registerAlgorithm('kem', 'TEST-KEM-1', ml_kem768);
  const k = generateKey('TEST-KEM-1');
  assert.equal(jweDecrypt(jweEncrypt({ plug: 1 }, k.publicJwk), k.privateJwk).header.alg, 'TEST-KEM-1');
  assert.ok(KEM_ALGS.includes('TEST-KEM-1'));
  registerAlgorithm('signature', 'TEST-SIG-1', ml_dsa44);
  assert.ok(PQ_ALGS.includes('TEST-SIG-1'));
  assert.equal(sigOk('TEST-SIG-1').good, true);
  assert.throws(() => registerAlgorithm('kem', 'TEST-KEM-1', ml_kem768), /already registered/);
  assert.throws(() => registerAlgorithm('signature', 'EdDSA', ml_dsa44), /already registered/);
  assert.throws(() => registerAlgorithm('kem', 'bad name!', ml_kem768), /Algorithm name/);
  assert.throws(() => registerAlgorithm('kem', 'NO-METHODS', {}), /needs/);
  assert.throws(() => registerAlgorithm('hash', 'NOT-A-KIND', ml_kem768), /kind/);
});

test('catalogue is consistent: unique ids, every jurisdiction names known algorithms and known conditions, every gap has a reason', () => {
  const ids = ALGORITHMS.map((a) => a.id);
  assert.equal(new Set(ids).size, ids.length);
  const known = new Set(ids);
  for (const j of JURISDICTIONS) {
    for (const a of [...j.kem, ...j.sig]) assert.ok(known.has(a), `${j.id} names unknown algorithm ${a}`);
    for (const n of j.needs) assert.notEqual(evalNeed(n, { pqProfile: 'balanced' }).text, n, `${j.id}: unknown condition ${n}`);
    for (const d of j.dates) assert.match(d.on, /^\d{4}-\d{2}-\d{2}$/);
    if (j.profile) assert.ok(PROFILES[j.profile]);
  }
  for (const a of ALGORITHMS) {
    if (a.impl === 'no') assert.ok(a.why && a.why.length > 20, `${a.id} needs a reason`);
    else if (a.kind === 'signature') assert.ok(PQ_ALGS.includes(a.id), `${a.id} is claimed as implemented but jose.js does not have it`);
    else if (a.kind === 'kem' || a.kind === 'hybrid-kem') assert.ok(KEM_ALGS.includes(a.id), `${a.id} is claimed as implemented but jose.js does not have it`);
  }
  for (const p of Object.values(PROFILES)) {
    assert.ok(ML_DSA_SETS.includes(p.sig)); assert.ok(SLH_DSA_SETS.includes(p.backupSig));
    for (const k of [...p.kemOffer, ...p.kemPureOffer]) assert.ok(KEM_ALGS.includes(k), k);
  }
});

test('profiles and aliases resolve; unknown names fall back to balanced', () => {
  assert.equal(resolveProfile('high'), 'high'); assert.equal(resolveProfile('CNSA2'), 'high'); assert.equal(resolveProfile('asd'), 'high');
  assert.equal(resolveProfile('bsi'), 'balanced'); assert.equal(resolveProfile('whatever'), 'balanced'); assert.equal(resolveProfile(undefined), 'balanced');
});

const cfg = (o = {}) => ({ pqProfile: 'balanced', pqAlg: 'ML-DSA-65', pqBackupAlg: 'SLH-DSA-SHA2-128s', pqAllowPure: false, cryptoPolicy: 'hybrid', tlsCertFile: '', ...o });

test('coverage tells the truth: Korea is a gap, China is "nothing to implement yet", CNSA 2.0 stays partial, level-5 bodies need the high profile', () => {
  const by = (c, rt) => Object.fromEntries(coverage(c, rt).map((j) => [j.id, j]));
  const bal = by(cfg(), { tlsGroups: [] });
  assert.equal(bal['kr-kpqc'].status, 'gap');
  assert.deepEqual(bal['kr-kpqc'].gaps.map((g) => g.id).sort(), ['AIMer', 'HAETAE', 'NTRU+', 'SMAUG-T']);
  assert.equal(bal.cn.status, 'watch');
  assert.equal(bal['us-nist'].status, 'covered'); // LMS/XMSS missing, reasons given
  assert.ok(bal['us-nist'].gaps.every((g) => g.why));
  assert.equal(bal['au-asd'].status, 'partial', 'ASD wants level 5; the balanced profile does not meet it');
  assert.equal(bal['de-bsi'].status, 'partial', 'BSI wants a hybrid TLS group; none on this runtime');
  const high = by(cfg({ pqProfile: 'high', pqAlg: 'ML-DSA-87', pqBackupAlg: 'SLH-DSA-SHA2-256s' }), { tlsGroups: ['SecP384r1MLKEM1024'] });
  assert.equal(high['au-asd'].status, 'covered', 'all checks pass, no gaps; only the advisory caveat remains');
  assert.deepEqual(high['au-asd'].gaps, []);
  assert.ok(high['au-asd'].checks.every((c) => c.ok));
  assert.equal(high['us-cnsa2'].status, 'partial', 'SHA-256 in the registry chain and no LMS/XMSS are a stated gap, not hidden');
  assert.equal(high['de-bsi'].status, 'covered');
  const pure = by(cfg({ pqAllowPure: true }), { tlsGroups: ['X25519MLKEM768'] });
  assert.equal(pure['de-bsi'].status, 'partial', 'BSI and ANSSI forbid standalone PQ: PQ_ALLOW_PURE_KEM=true breaks the "hybrid" condition');
  assert.equal(pure['fr-anssi'].checks.find((c) => c.need === 'hybrid').ok, false);
  const classic = by(cfg({ cryptoPolicy: 'classic' }), { tlsGroups: ['X25519MLKEM768'] });
  assert.equal(classic.eu.checks.find((c) => c.need === 'hybrid').ok, false);
});

test('profile self-check lists what is wrong', () => {
  const ok = checkProfile('high', cfg({ pqProfile: 'high', pqAlg: 'ML-DSA-87', pqBackupAlg: 'SLH-DSA-SHA2-256s' }), { tlsGroups: ['SecP384r1MLKEM1024'] });
  assert.equal(ok.ok, true); assert.deepEqual(ok.offers.kem, ['ML-KEM-1024-P384', 'X-Wing']);
  const wrong = checkProfile('high', cfg(), { tlsGroups: [] });
  assert.equal(wrong.ok, false);
  assert.ok(wrong.items.some((i) => !i.ok && /ML-DSA-87/.test(i.text)));
  assert.deepEqual(checkProfile('balanced', cfg({ pqAllowPure: true }), {}).offers.kem, ['X-Wing', 'ML-KEM-768']);
});

test('TLS group selection keeps only the hybrid groups the runtime knows, in profile order', () => {
  const known = new Set(['X25519MLKEM768', 'SecP384r1MLKEM1024']);
  const probe = (g) => { if (!known.has(g)) throw new Error('unknown group'); };
  assert.deepEqual(pickTlsGroups(PROFILES.high.tls, probe), ['SecP384r1MLKEM1024', 'X25519MLKEM768']);
  assert.deepEqual(pickTlsGroups(PROFILES.balanced.tls, probe), ['X25519MLKEM768']);
  assert.deepEqual(pickTlsGroups(PROFILES.balanced.tls, () => { throw new Error('OpenSSL 3.0'); }), []);
});

test('config follows PQ_PROFILE, and every single setting can still be overridden', () => {
  const run = (env) => JSON.parse(execFileSync(process.execPath, ['--input-type=module', '-e', "import('./src/config.js').then(({config:c})=>console.log(JSON.stringify({p:c.pqProfile,a:c.pqAlg,b:c.pqBackupAlg,pure:c.pqAllowPure,x:c.pqExperimental})))"], { env: { ...process.env, MASTER_KEY: 'x'.repeat(40), ...env }, cwd: new URL('..', import.meta.url) }).toString().trim().split('\n').pop());
  assert.deepEqual(run({}), { p: 'balanced', a: 'ML-DSA-65', b: 'SLH-DSA-SHA2-128s', pure: false, x: false });
  assert.deepEqual(run({ PQ_PROFILE: 'cnsa2' }), { p: 'high', a: 'ML-DSA-87', b: 'SLH-DSA-SHA2-256s', pure: false, x: false });
  assert.deepEqual(run({ PQ_PROFILE: 'high', PQ_SIGNATURE_ALG: 'ML-DSA-65', PQ_BACKUP_SIGNATURE_ALG: 'SLH-DSA-SHAKE-192f', PQ_ALLOW_PURE_KEM: 'true', PQ_EXPERIMENTAL: '1' }), { p: 'high', a: 'ML-DSA-65', b: 'SLH-DSA-SHAKE-192f', pure: true, x: true });
  assert.equal(run({ PQ_PROFILE: 'nonsense', PQ_SIGNATURE_ALG: 'RSA-9000' }).a, 'ML-DSA-65');
});

test('jose.js exposes isKem, and a signature key is not treated as a KEM', () => {
  assert.equal(jose.isKem('X-Wing'), true); assert.equal(jose.isKem('ML-DSA-65'), false); assert.equal(jose.isKem('ECDH-ES'), false);
  assert.equal(jose.isPq('ML-KEM-1024'), true); assert.equal(jose.isPq('ES256'), false);
});
