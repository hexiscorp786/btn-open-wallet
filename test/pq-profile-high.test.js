import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// The HIGH crypto profile (CNSA 2.0 / ASD / India CII level), end to end: boots a second real server with PQ_PROFILE=high and checks
// that BTN signs with ML-DSA-87 and SLH-DSA-SHA2-256s, offers ML-KEM-1024 + P-384 for encrypted answers, prefers AES-256-GCM, and refuses
// standalone ML-KEM unless an operator allows it.
const PORT = 4312;
process.env.PORT = String(PORT);
process.env.PUBLIC_URL = `http://localhost:${PORT}`;
process.env.PGLITE_MEMORY = '1';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'el-high-'));
process.env.ADMIN_EMAIL = 'admin@test.example';
process.env.ADMIN_PASSWORD = 'AdminPass12345';
process.env.SEED_DEMO = 'true';
process.env.PQ_PROFILE = 'high';

const { start } = await import('../src/server.js');
const { config } = await import('../src/config.js');
const { generateKey, jweEncrypt, KEM_ALGS } = await import('../src/lib/jose.js');
const base = `http://localhost:${PORT}`;
let server; let cookie = '';
const call = async (method, url, body) => {
  const r = await fetch(base + url, { method, headers: { 'content-type': 'application/json', 'x-requested-with': 'BTNOpenWallet', cookie }, body: body ? JSON.stringify(body) : undefined });
  const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  const text = await r.text(); let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: r.status, json };
};
const ok = async (m, u, b) => { const r = await call(m, u, b); assert.ok(r.status < 300, `${m} ${u} -> ${r.status} ${JSON.stringify(r.json)}`); return r.json; };

before(async () => { ({ server } = await start()); await ok('POST', '/api/auth/login', { email: 'admin@test.example', password: 'AdminPass12345' }); });
after(async () => { server.close(); setTimeout(() => process.exit(0), 200).unref(); });

test('high profile: configuration follows the profile, and the standards report agrees', async () => {
  assert.equal(config.pqProfile, 'high');
  assert.equal(config.pqAlg, 'ML-DSA-87');
  assert.equal(config.pqBackupAlg, 'SLH-DSA-SHA2-256s');
  const caps = (await call('GET', '/.well-known/btn-crypto')).json;
  assert.equal(caps.profile, 'high');
  assert.equal(caps.signatures.companion, 'ML-DSA-87');
  assert.deepEqual(caps.keyEncapsulation.offered, ['ML-KEM-1024-P384', 'X-Wing']);
  assert.deepEqual(caps.contentEncryption, ['A256GCM', 'A128GCM']);
  assert.equal(caps.keyEncapsulation.standaloneMlKem, false);
  const st = (await call('GET', '/api/admin/security/standards')).json;
  assert.equal(st.profile.active, 'high');
  const cnsa = st.jurisdictions.find((j) => j.id === 'us-cnsa2');
  assert.equal(cnsa.checks.find((c) => c.need === 'level5').ok, true);
  assert.equal(cnsa.checks.find((c) => c.need === 'aes256-first').ok, true);
  assert.equal(cnsa.status, 'partial'); // SHA-256 in the registry chain and no LMS/XMSS: stated, not hidden
});

test('high profile: encrypted answers use ML-KEM-1024 + P-384 and AES-256-GCM; standalone ML-KEM is refused', async () => {
  const v = (await ok('POST', '/api/verifier/verifiers', { slug: 'high-bank', name: 'High Bank' })).verifier;
  const rq = await ok('POST', `/api/verifier/verifiers/${v.id}/requests`, { requireShipping: false, responseMode: 'direct_post.jwt' });
  const jwt = await (await fetch(rq.requestUri)).text();
  const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());
  const keys = payload.client_metadata.jwks.keys;
  assert.deepEqual(keys.filter((k) => k.kty === 'AKP').map((k) => k.alg), ['ML-KEM-1024-P384', 'X-Wing']);
  assert.deepEqual(payload.client_metadata.encrypted_response_enc_values_supported, ['A256GCM', 'A128GCM']);
  assert.ok(keys.every((k) => !['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'].includes(k.alg)), 'no standalone ML-KEM key is offered');

  // an answer encrypted to the ML-KEM-1024 + P-384 key is opened (the request then fails later, on the wrong state, not on decryption)
  const hybridKey = keys.find((k) => k.alg === 'ML-KEM-1024-P384');
  const good = jweEncrypt({ state: 'definitely-not-the-state' }, hybridKey, { enc: 'A256GCM', kid: hybridKey.kid });
  assert.equal(JSON.parse(Buffer.from(good.split('.')[0], 'base64url').toString()).alg, 'ML-KEM-1024-P384');
  const r1 = await fetch(payload.response_uri, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ response: good }) });
  assert.match(await r1.text(), /State does not match/);

  // a standalone ML-KEM-1024 answer is refused, even for a key that would work
  const pure = generateKey('ML-KEM-1024').publicJwk;
  const refused = jweEncrypt({ state: 'x' }, { ...pure, kid: hybridKey.kid }, { enc: 'A256GCM', kid: hybridKey.kid });
  const r2 = await fetch(payload.response_uri, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ response: refused }) });
  assert.match(await r2.text(), /could not be opened/);
  assert.ok(KEM_ALGS.includes('ML-KEM-1024'));
});

test('high profile: registry checkpoints carry ML-DSA-87 and SLH-DSA-SHA2-256s and verify', async () => {
  // one real BTN event from the demo wallet, so the registry has something to checkpoint
  const { DEMO } = await import('../src/services/demo.js');
  const { emit } = await import('../src/services/btnEvents.js');
  const owner = await (await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'BTNOpenWallet' }, body: JSON.stringify({ email: DEMO.owner, password: DEMO.password }) })).headers.get('set-cookie');
  const me = await (await fetch(`${base}/api/auth/me`, { headers: { cookie: owner.split(';')[0] } })).json();
  const w = me.wallets[0];
  await emit({ actorDid: w.did, walletId: w.id, type: 'AUTOMATION_RULE_SET', subjectRef: w.did, data: { direction: 'receive' }, now: true });
  await ok('POST', '/api/admin/btn/flush');
  const cp = await ok('POST', '/api/admin/registry/checkpoint');
  assert.ok(cp.signatures['ML-DSA-87'] && cp.signatures['SLH-DSA-SHA2-256s'], Object.keys(cp.signatures).join());
  const vc = (await call('GET', '/btn-registry/checkpoints/verify')).json;
  assert.equal(vc.ok, true, JSON.stringify(vc.checks));
  assert.ok(vc.checks['ML-DSA-87'].ok && vc.checks['SLH-DSA-SHA2-256s'].ok);
  const bom = (await call('GET', '/api/admin/security/cbom')).json;
  assert.ok(bom.components.some((c) => c.name === 'ML-DSA-87' && c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === 5));
  assert.ok(bom.components.some((c) => c.name === 'ML-KEM-1024-P384'));
});
