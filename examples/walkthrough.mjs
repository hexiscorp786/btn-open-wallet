// A 60-line, no-server tour of how credentials, selective disclosure and verification work.
// Run:  node examples/walkthrough.mjs
// It plays all three roles (issuer, holder/wallet, verifier) in one file, using the same library code the wallet uses.
process.env.MASTER_KEY = 'walkthrough-only-key-walkthrough-only-key';
process.env.PUBLIC_URL = 'http://localhost:3000';

const { generateEd25519, signJwt } = await import('../src/lib/crypto.js');
const { issueSdJwt, present, verifySdJwt } = await import('../src/lib/sdjwt.js');

const say = (title, v) => console.log(`\n== ${title}\n${typeof v === 'string' ? v : JSON.stringify(v, null, 2)}`);
const signerFor = (kid, key) => ({ kid, signJwt: (header, payload) => signJwt({ ...header, kid }, payload, key.privateJwk) });

// 1. Three parties, each with an Ed25519 key. In the real system each key sits behind a did:web identifier.
const dgft = generateEd25519(), wallet = generateEd25519();
const issuer = signerFor('did:web:example.org:issuers:dgft#key-1', dgft);
const holder = signerFor('did:web:example.org:wallets:w1#key-1', wallet);

// 2. ISSUER signs an IEC credential. Some details are "disclosable" (hidden unless the holder chooses to reveal them).
const { token } = issueSdJwt({
  payload: {
    '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiableCredential', 'IECDIACredential'],
    issuer: 'did:web:example.org:issuers:dgft', iss: 'did:web:example.org:issuers:dgft',
    cnf: { kid: holder.kid, jwk: wallet.publicJwk },           // binds the credential to the wallet's key
  },
  subject: { id: 'did:web:example.org:wallets:w1', iec: 'ABCDE12345', legalName: 'Demo Exports Pvt Ltd', gstin: '24ABCDE1234F1Z5', status: 'Active' },
  disclosable: ['legalName', 'gstin', 'status'], signer: issuer,
});
say('Issued credential (what the wallet stores). Details are replaced by salted hashes:', token.split('~')[0].split('.')[1] && JSON.parse(Buffer.from(token.split('~')[0].split('.')[1], 'base64url')).credentialSubject);

// 3. VERIFIER asks for the IEC and the status only. It sends a one-time nonce and says who it is (its audience).
const request = { aud: 'did:web:example.org:verifiers:bank', nonce: 'one-time-random-value' };

// 4. HOLDER consents to share just `status` (and the always-visible `iec`). The wallet signs a key-binding proof.
const presentation = present({ token, reveal: ['status'], signer: holder, ...request });

// 5. VERIFIER checks everything: issuer signature, disclosures, binding to the holder, nonce and audience.
const result = await verifySdJwt(presentation, { resolveKey: async () => dgft.publicJwk, expectKb: request });
say('Verifier sees (legalName and gstin stay hidden):', result.subject);
say('Checks', result.checks.map((c) => `${c.ok ? 'PASS' : 'FAIL'}  ${c.label}`).join('\n'));

// 6. Replay: the same presentation sent to a different verifier is rejected.
const replay = await verifySdJwt(presentation, { resolveKey: async () => dgft.publicJwk, expectKb: { ...request, aud: 'did:web:example.org:verifiers:other-bank' } });
say('Replay to another verifier', replay.checks.filter((c) => !c.ok).map((c) => `FAIL  ${c.label}`).join('\n') || 'unexpectedly accepted');
