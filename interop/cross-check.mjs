// Cross-checks BTN Open Wallet's own crypto against independent open-source implementations, both directions:
//   ISO mdoc            <-> @auth0/mdl                (DeviceResponse with the OpenID4VP session transcript)
//   IETF SD-JWT VC      <-> @sd-jwt/sd-jwt-vc         (OpenWallet Foundation sd-jwt-js, key binding)
//   eddsa-jcs-2022      <-> Digital Bazaar data-integrity
//   eddsa-rdfc-2022     <-> Digital Bazaar data-integrity (RDF canonicalisation)
//   Ed25519Signature2020<-> Digital Bazaar ed25519-signature-2020 (used by MOSIP Inji and Sunbird RC)
// Run:  cd interop && npm install && npm run check
import 'reflect-metadata';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { Verifier, Document, DeviceResponse, MDoc } from '@auth0/mdl';
import { SdJwtVcInstance } from '@sd-jwt/sd-jwt-vc';
import { ES256, digest, generateSalt } from '@sd-jwt/crypto-nodejs';
import jsigs from 'jsonld-signatures';
import { DataIntegrityProof } from '@digitalbazaar/data-integrity';
import { createSignCryptosuite, createVerifyCryptosuite } from '@digitalbazaar/eddsa-jcs-2022-cryptosuite';
import { cryptosuite as eddsaRdfc } from '@digitalbazaar/eddsa-rdfc-2022-cryptosuite';
import * as Ed25519Multikey from '@digitalbazaar/ed25519-multikey';
import { Ed25519Signature2020 } from '@digitalbazaar/ed25519-signature-2020';
import { Ed25519VerificationKey2020 } from '@digitalbazaar/ed25519-verification-key-2020';
import * as mdoc from '../src/lib/mdoc.js';
import * as sd from '../src/lib/sdjwt.js';
import { generateKey, sign } from '../src/lib/jose.js';
import { b64u } from '../src/lib/util.js';
import { addProof, addProofRdfc, verifyProofs } from '../src/lib/formats.js';
import { b58dec } from '../src/lib/did.js';
import { BTN_CONTEXT } from '../src/lib/contexts.js';

const require = createRequire(import.meta.url);
const x509 = createRequire(new URL('../package.json', import.meta.url))('@peculiar/x509'); // the wallet's own copy
const ctxs = new Map([...require('@digitalbazaar/credentials-context').contexts, ...require('ed25519-signature-2020-context').contexts, ...require('@digitalbazaar/data-integrity-context').contexts]);
x509.cryptoProvider.set(crypto.webcrypto);
const results = [];
const check = async (name, fn) => { try { const ok = await fn(); results.push([name, ok === true ? 'PASS' : `FAIL ${ok}`]); } catch (e) { results.push([name, `FAIL ${e.message}`]); } };
const es = (k) => ({ alg: 'ES256', sign: (d) => sign(k, d, 'ES256'), signJwt: (h, p) => { const i = `${b64u.encJson({ alg: 'ES256', ...h })}.${b64u.encJson(p)}`; return `${i}.${b64u.enc(sign(k, i, 'ES256'))}`; } });

// ---------------- ISO mdoc ----------------
const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const caKeys = await crypto.webcrypto.subtle.generateKey(alg, true, ['sign', 'verify']);
const cert = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: '01', name: 'CN=Interop test IACA, C=IN', notBefore: new Date(Date.now() - 864e5), notAfter: new Date(Date.now() + 864e5 * 30), signingAlgorithm: alg, keys: caKeys,
  extensions: [new x509.BasicConstraintsExtension(true, 0, true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.digitalSignature, true)] });
const issJwk = await crypto.webcrypto.subtle.exportKey('jwk', caKeys.privateKey);
const issPub = { kty: 'EC', crv: 'P-256', x: issJwk.x, y: issJwk.y };
const dev = generateKey('ES256');
const transcript = mdoc.sessionTranscript({ clientId: 'x509_san_dns:bank.example', nonce: 'n-1', responseUri: 'https://bank.example/response' });
await check('mdoc: BTN issues and presents -> @auth0/mdl verifies', async () => {
  const tok = mdoc.issueMdoc({ docType: mdoc.doctypeFor('InvoiceCredential'), claims: { invoiceNumber: 'INV-1', invoiceValue: 100 }, meta: { jti: 'urn:uuid:1', issuer: 'did:web:issuer.example' }, deviceJwk: dev.publicJwk, signer: es(issJwk), x5c: [Buffer.from(cert.rawData).toString('base64')], validUntil: new Date(Date.now() + 864e5) });
  const dr = mdoc.presentMdoc(tok, { reveal: ['invoiceNumber'], deviceSigner: es(dev.privateJwk), transcript });
  const out = await new Verifier([cert.toString('pem')]).verify(Buffer.from(dr, 'base64url'), { encodedSessionTranscript: mdoc.sessionTranscriptBytes(transcript) });
  return out.documents[0].getIssuerNameSpace('in.gov.dgft.btn.1').invoiceNumber === 'INV-1' || 'claim missing';
});
await check('mdoc: @auth0/mdl issues and presents -> BTN verifies', async () => {
  const doc = await new Document('in.gov.dgft.btn.InvoiceCredential.1').addIssuerNameSpace('in.gov.dgft.btn.1', { invoiceNumber: 'INV-9' })
    .useDigestAlgorithm('SHA-256').addValidityInfo({ signed: new Date(), validUntil: new Date(Date.now() + 864e5) }).addDeviceKeyInfo({ deviceKey: dev.publicJwk })
    .sign({ issuerPrivateKey: issJwk, issuerCertificate: cert.toString('pem'), alg: 'ES256' });
  const pd = { id: 'q', input_descriptors: [{ id: 'in.gov.dgft.btn.InvoiceCredential.1', format: { mso_mdoc: { alg: ['ES256'] } }, constraints: { limit_disclosure: 'required', fields: [{ path: ["$['in.gov.dgft.btn.1']['invoiceNumber']"], intent_to_retain: false }] } }] };
  const resp = await DeviceResponse.from(new MDoc([doc])).usingPresentationDefinition(pd).usingSessionTranscriptBytes(Buffer.from(mdoc.sessionTranscriptBytes(transcript))).authenticateWithSignature(dev.privateJwk, 'ES256').sign();
  const o = mdoc.openDeviceResponse(Buffer.from(resp.encode()).toString('base64url'), { transcript });
  const r = mdoc.checkIssuerSigned(o.parsed, issPub);
  return (o.deviceOk && r.sigOk && r.digestsOk && mdoc.claimsOf(o.parsed).invoiceNumber === 'INV-9') || JSON.stringify({ device: o.deviceOk, ...r });
});

// ---------------- SD-JWT VC ----------------
const iss = generateKey('ES256'); const hol = generateKey('ES256');
const lib = new SdJwtVcInstance({ signer: await ES256.getSigner(iss.privateJwk), verifier: await ES256.getVerifier(iss.publicJwk), signAlg: 'ES256', hasher: digest, hashAlg: 'sha-256', saltGenerator: generateSalt,
  kbSigner: await ES256.getSigner(hol.privateJwk), kbSignAlg: 'ES256', kbVerifier: await ES256.getVerifier(hol.publicJwk) });
await check('SD-JWT VC: BTN issues and presents (key binding) -> sd-jwt-js verifies', async () => {
  const tok = sd.issueDcSdJwt({ claims: { iss: 'https://issuer.example', vct: 'urn:btn:vct:InvoiceCredential', iat: Math.floor(Date.now() / 1000), cnf: { jwk: hol.publicJwk }, invoiceNumber: 'INV-1', invoiceValue: 100 }, disclosable: ['invoiceValue'], signer: es(iss.privateJwk) }).token;
  const r = await lib.verify(sd.present({ token: tok, reveal: ['invoiceValue'], signer: es(hol.privateJwk), aud: 'https://bank.example', nonce: 'n1' }), { requiredClaimKeys: ['invoiceValue'], keyBindingNonce: 'n1' });
  return (r.payload.invoiceValue === 100 && !!r.kb) || 'claims or key binding missing';
});
await check('SD-JWT VC: sd-jwt-js issues and presents -> BTN verifies', async () => {
  const t = await lib.issue({ iss: 'https://issuer.example', vct: 'urn:btn:vct:InvoiceCredential', iat: Math.floor(Date.now() / 1000), cnf: { jwk: hol.publicJwk }, invoiceNumber: 'INV-2', invoiceValue: 7 }, { _sd: ['invoiceValue'] }, { header: { typ: 'dc+sd-jwt' } });
  const p = await lib.present(t, { invoiceValue: true }, { kb: { payload: { aud: 'https://bank.example', nonce: 'n2', iat: Math.floor(Date.now() / 1000) } } });
  const v = await sd.verifySdJwt(p, { resolveKey: async () => ({ publicJwk: iss.publicJwk, via: 'test' }), expectKb: { aud: 'https://bank.example', nonce: 'n2' } });
  return v.checks.every((c) => c.ok) || JSON.stringify(v.checks.filter((c) => !c.ok));
});

// ---------------- W3C Data Integrity ----------------
const BTN = 'https://wallet.example/contexts/btn/v1';
ctxs.set(BTN, BTN_CONTEXT);
const mk = await Ed25519Multikey.generate();
const did = `did:key:${mk.publicKeyMultibase}`; mk.id = `${did}#${mk.publicKeyMultibase}`; mk.controller = did;
const k20 = await Ed25519VerificationKey2020.from({ id: mk.id, controller: did, publicKeyMultibase: mk.publicKeyMultibase, privateKeyMultibase: (await mk.export({ publicKey: true, secretKey: true })).secretKeyMultibase });
const sec = Buffer.from(b58dec((await mk.export({ publicKey: true, secretKey: true })).secretKeyMultibase.slice(1))).subarray(2, 34);
const jwk = { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(b58dec(mk.publicKeyMultibase.slice(1))).subarray(2).toString('base64url'), d: sec.toString('base64url') };
const ours = { alg: 'EdDSA', kid: mk.id, sign: (d) => sign(jwk, d, 'EdDSA') };
let vmType = 'Multikey';
const loader = async (url) => {
  if (ctxs.has(url)) return { document: ctxs.get(url), documentUrl: url };
  if (url.startsWith('did:key:')) {
    const vm = vmType === 'Multikey' ? { '@context': 'https://w3id.org/security/multikey/v1', id: mk.id, type: 'Multikey', controller: did, publicKeyMultibase: mk.publicKeyMultibase }
      : { '@context': 'https://w3id.org/security/suites/ed25519-2020/v1', id: mk.id, type: 'Ed25519VerificationKey2020', controller: did, publicKeyMultibase: mk.publicKeyMultibase };
    return { document: url.includes('#') ? vm : { '@context': 'https://www.w3.org/ns/did/v1', id: did, verificationMethod: [vm], assertionMethod: [mk.id] }, documentUrl: url };
  }
  throw new Error(`no document for ${url}`);
};
const purpose = () => new jsigs.purposes.AssertionProofPurpose();
const vc = (extra = []) => ({ '@context': ['https://www.w3.org/ns/credentials/v2', BTN, ...extra], id: 'urn:uuid:7', type: ['VerifiableCredential', 'IECDIACredential'], issuer: did, validFrom: '2026-01-01T00:00:00Z', credentialSubject: { id: 'did:example:holder', iec: 'ABCDE12345', legalName: 'Demo Exports' } });
await check('eddsa-jcs-2022: Digital Bazaar signs -> BTN verifies', async () => (await verifyProofs(await jsigs.sign(vc(), { suite: new DataIntegrityProof({ signer: mk.signer(), cryptosuite: createSignCryptosuite() }), purpose: purpose(), documentLoader: loader }), {})).ok);
await check('eddsa-jcs-2022: BTN signs -> Digital Bazaar verifies', async () => (await jsigs.verify(addProof(vc(), ours), { suite: new DataIntegrityProof({ cryptosuite: createVerifyCryptosuite() }), purpose: purpose(), documentLoader: loader })).verified);
await check('eddsa-rdfc-2022: Digital Bazaar signs -> BTN verifies', async () => (await verifyProofs(await jsigs.sign(vc(), { suite: new DataIntegrityProof({ signer: mk.signer(), cryptosuite: eddsaRdfc }), purpose: purpose(), documentLoader: loader }), {})).ok);
await check('eddsa-rdfc-2022: BTN signs -> Digital Bazaar verifies', async () => (await jsigs.verify(await addProofRdfc(vc(), ours, { suite: 'eddsa-rdfc-2022' }), { suite: new DataIntegrityProof({ cryptosuite: eddsaRdfc }), purpose: purpose(), documentLoader: loader })).verified);
const C20 = 'https://w3id.org/security/suites/ed25519-2020/v1';
await check('Ed25519Signature2020 (Inji, Sunbird RC): Digital Bazaar signs -> BTN verifies', async () => { vmType = '2020'; return (await verifyProofs(await jsigs.sign(vc([C20]), { suite: new Ed25519Signature2020({ key: k20 }), purpose: purpose(), documentLoader: loader }), {})).ok; });
await check('Ed25519Signature2020 (Inji, Sunbird RC): BTN signs -> Digital Bazaar verifies', async () => { vmType = '2020'; return (await jsigs.verify(await addProofRdfc(vc([C20]), ours, { suite: 'Ed25519Signature2020' }), { suite: new Ed25519Signature2020(), purpose: purpose(), documentLoader: loader })).verified; });

console.log('\nBTN Open Wallet: cross-checks against independent libraries\n');
for (const [n, r] of results) console.log(`${r.startsWith('PASS') ? '✓' : '✗'} ${n}${r.startsWith('PASS') ? '' : `\n    ${r}`}`);
const failed = results.filter(([, r]) => !r.startsWith('PASS')).length;
console.log(`\n${results.length - failed} of ${results.length} passed`);
process.exit(failed ? 1 : 0);
