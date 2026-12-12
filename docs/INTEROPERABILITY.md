# Interoperability: other wallets, issuers, verifiers and web apps

> Who BTN Open Wallet works with, how to connect, and how we know it works. Checked in **November 2026**.
> In the app: **Interop lab** (sidebar) shows the same matrix and checks any issuer or verifier you paste.

## 1. In one minute

| You are… | You can… | How |
|---|---|---|
| **Another wallet** (EU wallet, Inji, Lissi, walt.id, Sphereon, any OpenID4VC wallet) | Receive credentials from BTN issuers and answer BTN verifiers | Scan the "Any OpenID4VCI wallet" QR or the request QR. Formats: SD-JWT VC, mdoc, W3C JWT / JSON-LD |
| **An issuer** (DGFT, GSTN, Customs, a bank, a state platform) | Issue into BTN Open Wallet | Any OpenID4VCI 1.0 issuer. Give the holder an `openid-credential-offer://…` link or QR, or the https link `https://<wallet>/wallet/credential_offer?credential_offer_uri=…` |
| **A verifier** (bank, NBFC, marketplace, Customs) | Ask a BTN wallet for credentials | Any OpenID4VP 1.0 verifier: DID, X.509, OpenID Federation or unsigned `redirect_uri` identity; DCQL or Presentation Exchange; plain or encrypted answers |
| **A website or web app** | Add "Share with my wallet" / "Add to my wallet" | Web SDK `https://<wallet>/sdk/btn-wallet.js` (section 4) |
| **A back-office system** | Verify or issue with plain REST | W3C VC API at `https://<wallet>/vc-api` (section 5) |
| **Anyone** | Check a credential from any wallet | Public page `https://<wallet>/#/check` (no account) |

## 2. Profiles and ecosystems

| Profile / ecosystem | Supported | In place | Not yet |
|---|---|---|---|
| **HAIP 1.0** (OpenID4VC High Assurance) | Partly | SD-JWT VC and ISO mdoc, ES256, issuer keys in `x5c`, PAR + PKCE, DPoP, wallet attestation, nonce endpoint, Token Status List, DCQL, `x509_san_dns` / `x509_hash`, encrypted answers | Hardware key attestation (needs a phone app), EU trusted lists, OIDF conformance run |
| **EU wallet (ARF)** relying parties and wallets | Partly | `eudi-openid4vp://`, `haip-vp://`, `mdoc-openid4vp://`, `eudi-openid4ci://`, `haip-vci://` links; mdoc session transcript (OpenID4VP Annex B) | PID, EU access / registration certificates (governance); Bluetooth proximity (native app) |
| **DIIP v4** (business wallets) | Yes | SD-JWT VC + W3C VC 2.0 (JOSE), did:jwk / did:web / did:key, pre-authorised code with PIN, DCQL, Token Status List, Bitstring Status List | — |
| **India Stack**: MOSIP Inji, Sunbird RC | Partly | JSON-LD with **Ed25519Signature2020** and **eddsa-rdfc-2022** (RDF canonicalisation), multibase keys (`publicKeyMultibase`), `ldp_vc` over OpenID4VCI, Presentation Exchange for older verifiers | Issuer-specific JSON-LD contexts must be allowed (`JSONLD_CONTEXT_ALLOWLIST`); RSA and secp256k1 suites |
| **UNTP** (UN Transparency Protocol) | Partly | Identity anchor, traceability event, identity resolver | Product passport, conformity credential |
| **W3C VC API** | Yes | verify credential, verify presentation, issue, status | — |
| **Websites / web apps** | Yes | Web SDK: Digital Credentials API, wallet-app links, https wallet links, QR | — |
| **WE BUILD** (EU business wallets pilot) | Partly | 15 WE BUILD types with their own vct, eInvoice rules IR-EI-01…09, credential offer endpoint + owner rules, BTN Directory, mutual identification (`verifier_info`), registration certificates with over-asking checks, LoTE, AuthZEN, registered delivery evidence, pairwise sign-in, test-bed self-check. [Details](WEBUILD-ALIGNMENT.md) | Qualified services (QEAA, QERDS) and EU trusted lists (governance); ETSI evidence URIs to confirm |
| DIDComm v2, Aries, AnonCreds | No | — | Different protocol family; bridge only if a partner needs it |

"Supported" means built to the published profile and tested here. Certification (OpenID Foundation conformance, EU wallet certification) needs a public deployment and is a separate step.

## 3. How we know it works: cross-checks with independent software

Our own code signs and the other library verifies, and the other way round. These run in GitHub Actions (job `interop`) and locally with `npm run interop:check`.

| What | Independent library | Direction |
|---|---|---|
| ISO mdoc (issue + DeviceResponse with OpenID4VP session transcript) | `@auth0/mdl` | both |
| IETF SD-JWT VC with key binding | `@sd-jwt/sd-jwt-vc` (OpenWallet Foundation) | both |
| `eddsa-jcs-2022` | Digital Bazaar `data-integrity` | both |
| `eddsa-rdfc-2022` | Digital Bazaar `data-integrity` | both |
| `Ed25519Signature2020` (Inji, Sunbird RC) | Digital Bazaar `ed25519-signature-2020` | both |

Two real interop bugs were found and fixed by these checks before release (COSE header labels after re-encoding an mdoc; `@context` inside JCS proofs). This is why they stay in CI.

Next step, once deployed on a public https domain: run the OpenID Foundation conformance suites (OpenID4VCI 1.0, OpenID4VP 1.0, HAIP) and a test round with the EU reference wallet and Inji; publish the results.

## 4. Websites and web apps: the web SDK

Your server creates the request (any OpenID4VP verifier, including the BTN verifier kit) and passes the link to the page:

```html
<script src="https://YOUR-WALLET/sdk/btn-wallet.js"></script>
<div id="share"></div>
<script>
  BTNWallet.requestPresentation({
    container: '#share',
    request: 'openid4vp://?client_id=…&request_uri=…',              // from your verifier
    dcApiRequest: { protocol: 'openid4vp-v1-signed', data: { request: '<signed request>' } }, // optional
    onDigitalCredential: (data) => fetch('/verifier/dc-api', { method: 'POST', body: JSON.stringify(data) }),
    pollUrl: '/verifier/status/123',          // your endpoint; done when status is not "pending"
    onDone: (result) => showResult(result),
  });
</script>
```

The widget offers, in order: a browser / phone wallet (W3C Digital Credentials API, when available), a wallet app on the same device (`openid4vp://`), BTN Open Wallet on the web (https link), and a QR code for any wallet on another device. `BTNWallet.offerCredential({ container, offer })` does the same for issuing, and `BTNWallet.verify(credential)` checks any credential.

Working example: `examples/web-app/server.mjs`, a small bank website (run instructions at the top of the file). Allow `img-src` from the wallet origin in your page's Content-Security-Policy (for the QR image).

## 5. Back-office systems: W3C VC API

| Endpoint | Auth | Body |
|---|---|---|
| `GET /vc-api` | none | discovery |
| `POST /vc-api/credentials/verify` | none | `{ verifiableCredential, options: { checkStatus, allowUntrusted } }`: any format (JSON-LD, JWT, SD-JWT, SD-JWT VC, mdoc) |
| `POST /vc-api/presentations/verify` | none | `{ verifiablePresentation, options: { challenge, domain } }` |
| `POST /vc-api/credentials/issue` | `Bearer VC_API_TOKEN` | `{ credential: { type, issuer, credentialSubject }, options: { format: ldp_vc \| jwt_vc_json, cryptosuite } }` |
| `POST /vc-api/credentials/status` | `Bearer VC_API_TOKEN` | `{ credentialId, status: revoked \| suspended \| active }` |

Answers use the VC API shape `{ verified, checks, warnings, errors }` plus BTN detail (`results`, `credentialSubject`, `status`). CORS is open for these public endpoints.

## 6. For wallet developers: how to open BTN Open Wallet

| Purpose | Address |
|---|---|
| Wallet metadata (formats, verifier identities, endpoints) | `GET /wallet/metadata` (also `/.well-known/openid4vp-wallet`) |
| Open a presentation request (OpenID4VP `authorization_endpoint`) | `GET /wallet/authorize?client_id=…&request_uri=…` or the full request by value |
| Open a credential offer (OpenID4VCI `credential_offer_endpoint`) | `GET /wallet/credential_offer?credential_offer_uri=…` |
| QR image of any link | `GET /qr.svg?text=…` |

The wallet also accepts pasted or scanned links in any of these schemes: `openid4vp`, `haip-vp`, `haip`, `eudi-openid4vp`, `mdoc-openid4vp`, `openid`, `openid-credential-offer`, `haip-vci`, `eudi-openid4ci`. After sharing, if the verifier answers with a `redirect_uri`, the person gets a "Return to …" button (same-device flow; only http(s) addresses are followed).

**Moving credentials between wallets.** A credential is bound to the key of the wallet it was issued to, so another wallet cannot present it honestly. BTN Open Wallet imports any credential file (one credential, a JSON list, a VP, or an OpenID4VCI credential response) and checks it, but stores only credentials bound to its own keys. To move a credential, use **Move to another wallet**: the issuer re-issues it to the new wallet and revokes the old copy ([WALLET-TO-WALLET.md](WALLET-TO-WALLET.md)). Export gives the credential as a standard file (`.sd-jwt`, `.jwt`, `.jsonld`, `.mdoc`).

## 7. Settings

| Setting | Meaning |
|---|---|
| `VC_API_TOKEN` | Bearer token for VC API issue and status (empty = off in production) |
| `LDP_CRYPTOSUITE` | Default JSON-LD proof: `eddsa-jcs-2022`, `eddsa-rdfc-2022` or `Ed25519Signature2020` (can also be chosen per offer) |
| `JSONLD_CONTEXT_ALLOWLIST` | URL prefixes of JSON-LD contexts that may be fetched (W3C, Data Integrity, Ed25519 2020 and BTN contexts are bundled) |
| `X509_TRUSTED_ROOTS`, `X509_TRUST_TEST_CA` | Roots for mdoc, SD-JWT VC and X.509 verifiers |
| `FEDERATION_ANCHOR_KIDS` | Pinned OpenID Federation trust anchor keys |
