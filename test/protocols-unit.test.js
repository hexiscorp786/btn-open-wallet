import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, signJws, jweEncrypt, jweDecrypt, canonicalize, thumbprint } from '../src/lib/jose.js';
import { parseJwt, verifyJwtSignature } from '../src/lib/crypto.js';
import { didKeyFromJwk, jwkFromDidKey, didJwkFromJwk } from '../src/lib/did.js';
import { tslEncode, tslRead, detectFormat } from '../src/lib/formats.js';
import { buildDcql, parseDcql, parsePresentationDefinition, mismatch } from '../src/lib/dcql.js';

test('JWS: EdDSA, ES256 and ML-DSA-44 sign and verify; a key of the wrong type is refused', () => {
  for (const alg of ['EdDSA', 'ES256', 'ML-DSA-44']) {
    const k = generateKey(alg);
    const t = parseJwt(signJws({ typ: 'JWT' }, { a: 1 }, k.privateJwk));
    assert.equal(t.header.alg, alg);
    assert.equal(verifyJwtSignature(t, k.publicJwk), true, alg);
  }
  const ed = generateKey('EdDSA'); const ec = generateKey('ES256');
  assert.equal(verifyJwtSignature(parseJwt(signJws({}, { a: 1 }, ed.privateJwk)), ec.publicJwk), false);
});

test('JWE ECDH-ES + A128GCM/A256GCM round trip; tampering is detected', () => {
  const k = generateKey('ES256');
  for (const enc of ['A128GCM', 'A256GCM']) assert.equal(jweDecrypt(jweEncrypt({ x: 1 }, k.publicJwk, { enc }), k.privateJwk).plaintext, '{"x":1}');
  const parts = jweEncrypt('secret', k.publicJwk).split('.');
  parts[3] = Buffer.from('tampered!').toString('base64url');
  assert.throws(() => jweDecrypt(parts.join('.'), k.privateJwk));
});

test('did:key (Ed25519 z6Mk..., P-256 zDn...) and did:jwk round trip; JWK thumbprint (RFC 7638 example)', () => {
  const ed = generateKey('EdDSA').publicJwk; const ec = generateKey('ES256').publicJwk;
  assert.match(didKeyFromJwk(ed), /^did:key:z6Mk/);
  assert.match(didKeyFromJwk(ec), /^did:key:zDn/);
  assert.equal(jwkFromDidKey(didKeyFromJwk(ec)).y, ec.y);
  assert.match(didJwkFromJwk(ec), /^did:jwk:/);
  const rfc = { kty: 'RSA', n: '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw', e: 'AQAB' };
  assert.equal(thumbprint(rfc), 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
});

test('JCS canonicalisation (RFC 8785) sorts keys and is stable', () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, { d: 'x', c: 2 }] }), '{"a":[true,null,{"c":2,"d":"x"}],"b":1}');
});

test('IETF Token Status List: 2-bit statuses encode and read back', () => {
  const lst = tslEncode([0, 1, 2, 0, 1, 0, 0, 2, 1]);
  assert.deepEqual([0, 1, 2, 3, 4, 7, 8].map((i) => tslRead(lst, 2, i)), [0, 1, 2, 0, 1, 2, 1]);
});

test('DCQL: built queries offer each format as an alternative; claim_sets mark optional claims; PE converts', () => {
  const q = buildDcql([{ id: 'invoice', type: 'InvoiceCredential', claims: [{ name: 'invoiceNumber' }, { name: 'dueDate', required: false }] }], ['vc+sd-jwt', 'dc+sd-jwt']);
  assert.deepEqual(q.credential_sets[0].options, [['invoice'], ['invoice.dc']]);
  const g = parseDcql(q);
  assert.equal(g.length, 1);
  assert.equal(g[0].alternatives.length, 2);
  assert.equal(g[0].alternatives[1].claims.find((c) => c.name === 'dueDate').required, false);
  assert.deepEqual(mismatch(g[0].alternatives[1], { type: 'InvoiceCredential', format: 'vc+sd-jwt' }, { invoiceNumber: 'X' }), ['Held as vc+sd-jwt, asked as dc+sd-jwt']);
  const pe = parsePresentationDefinition({ id: 'x', input_descriptors: [{ id: 'iec', format: { 'vc+sd-jwt': {} }, constraints: { fields: [{ path: ['$.type'], filter: { contains: { const: 'IECDIACredential' } } }, { path: ['$.credentialSubject.iec'] }] } }] });
  assert.equal(pe[0].alternatives[0].type, 'IECDIACredential');
  assert.equal(detectFormat({ type: ['VerifiableCredential'], proof: {} }), 'ldp_vc');
});
