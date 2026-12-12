import { test } from 'node:test';
import assert from 'node:assert/strict';
import process from 'node:process';
process.env.MASTER_KEY = 'test-master-key-test-master-key-123';
process.env.PUBLIC_URL = 'http://localhost:4999';

const { generateEd25519, signJwt, encrypt, decrypt, hashPassword, checkPassword } = await import('../src/lib/crypto.js');
const { issueSdJwt, verifySdJwt, present, splitSdJwt, decodeDisclosure } = await import('../src/lib/sdjwt.js');
const { newBits, setBit, getBit, encodeList, decodeList } = await import('../src/lib/statuslist.js');
const { b64u } = await import('../src/lib/util.js');

const mk = () => {
  const issuerKey = generateEd25519(); const holderKey = generateEd25519();
  const mkSigner = (kid, k) => ({ kid, signJwt: (h, p) => signJwt({ ...h, kid }, p, k.privateJwk) });
  const issuer = mkSigner('did:web:i#key-1', issuerKey); const holder = mkSigner('did:web:h#key-1', holderKey);
  const { token } = issueSdJwt({
    payload: { issuer: 'did:web:i', iss: 'did:web:i', cnf: { kid: 'did:web:h#key-1', jwk: holderKey.publicJwk } },
    subject: { id: 'did:web:h', iec: 'ABC1234567', secret: 'hidden-value', name: 'Acme' }, disclosable: ['secret', 'name'], signer: issuer,
  });
  return { token, issuerKey, holderKey, holder, resolveKey: async () => issuerKey.publicJwk };
};

test('selective disclosure reveals only chosen claims; the rest stay hidden', async () => {
  const { token, holder, resolveKey } = mk();
  const p = present({ token, reveal: ['name'], signer: holder, aud: 'v', nonce: 'n1' });
  const r = await verifySdJwt(p, { resolveKey, expectKb: { aud: 'v', nonce: 'n1' } });
  assert.ok(r.checks.every((c) => c.ok), JSON.stringify(r.checks));
  assert.equal(r.subject.name, 'Acme'); assert.equal('secret' in r.subject, false); assert.equal(r.subject.iec, 'ABC1234567');
  assert.ok(!p.includes(Buffer.from('hidden-value').toString('base64url')));
});

test('tampering with a disclosure, the issuer JWT, or the key binding is detected', async () => {
  const { token, holder, resolveKey } = mk();
  const p = present({ token, reveal: ['name', 'secret'], signer: holder, aud: 'v', nonce: 'n1' });
  const parts = p.split('~');
  // forged disclosure value
  const [salt, name] = b64u.decJson(parts[1]);
  const forged = [...parts]; forged[1] = b64u.encJson([salt, name, 'EVIL']);
  const r1 = await verifySdJwt(forged.join('~'), { resolveKey, expectKb: { aud: 'v', nonce: 'n1' } });
  assert.equal(r1.checks.find((c) => c.id === 'disclosures').ok, false);
  // altered payload
  const j = parts[0].split('.'); const pl = b64u.decJson(j[1]); pl.credentialSubject.iec = 'HACKED0000'; j[1] = b64u.encJson(pl);
  const r2 = await verifySdJwt([j.join('.'), ...parts.slice(1)].join('~'), { resolveKey, expectKb: { aud: 'v', nonce: 'n1' } });
  assert.equal(r2.checks.find((c) => c.id === 'issuer_signature').ok, false);
  // wrong verifier or nonce (replay to another verifier)
  const r3 = await verifySdJwt(p, { resolveKey, expectKb: { aud: 'other', nonce: 'n1' } });
  assert.equal(r3.checks.find((c) => c.id === 'holder_binding').ok, false);
  const r4 = await verifySdJwt(p, { resolveKey, expectKb: { aud: 'v', nonce: 'n2' } });
  assert.equal(r4.checks.find((c) => c.id === 'holder_binding').ok, false);
  // presented by someone who is not the holder
  const thief = generateEd25519();
  const stolen = present({ token, reveal: ['name'], signer: { signJwt: (h, pp) => signJwt({ ...h, kid: 'did:web:h#key-1' }, pp, thief.privateJwk) }, aud: 'v', nonce: 'n1' });
  const r5 = await verifySdJwt(stolen, { resolveKey, expectKb: { aud: 'v', nonce: 'n1' } });
  assert.equal(r5.checks.find((c) => c.id === 'holder_binding').ok, false);
  // signed by a different issuer key
  const other = generateEd25519();
  const r6 = await verifySdJwt(token, { resolveKey: async () => other.publicJwk });
  assert.equal(r6.checks.find((c) => c.id === 'issuer_signature').ok, false);
});

test('status list bit order and round trip', () => {
  const b = newBits(); setBit(b, 0, true); setBit(b, 9, true); setBit(b, 131071, true);
  assert.equal(b[0], 0x80); assert.equal(b[1], 0x40);
  const d = decodeList(encodeList(b));
  assert.ok(getBit(d, 0) && getBit(d, 9) && getBit(d, 131071)); assert.ok(!getBit(d, 1));
  setBit(d, 9, false); assert.ok(!getBit(d, 9));
  assert.ok(encodeList(newBits()).length < 400, 'empty list compresses to a few hundred bytes');
});

test('encryption at rest and password hashing', () => {
  const c = encrypt('secret credential'); assert.notEqual(c, 'secret credential'); assert.equal(decrypt(c), 'secret credential');
  assert.throws(() => decrypt(c.slice(0, -2) + 'AA'));
  const h = hashPassword('Correct#Horse99'); assert.ok(checkPassword('Correct#Horse99', h)); assert.ok(!checkPassword('wrong', h));
});
