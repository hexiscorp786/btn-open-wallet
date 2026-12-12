# Open protocols: what BTN Open Wallet speaks

> One page for builders: every open standard used, its status, what is implemented, where the code is, how to try it, and what is **not** built yet (with the reason). Checked against the state of the standards in **November 2026**.

Legend: ✅ implemented and tested · 🟡 partial / test-kit only · ⬜ not built (see section 9)

## 1. Credential formats

| Standard | Status of the standard | Here | Code |
|---|---|---|---|
| W3C Verifiable Credentials Data Model 2.0 | W3C Recommendation (May 2025) | ✅ all credentials | `src/services/issuer.js` `buildCredential` |
| W3C VC secured as **SD-JWT** (`vc+sd-jwt`, RFC 9901 SD-JWT) | RFC 9901 | ✅ default; selective disclosure + key binding | `src/lib/sdjwt.js` |
| **IETF SD-JWT VC** (`dc+sd-jwt`, `vct`, ES256, `x5c`) | IETF draft, WG consensus; required by HAIP 1.0 | ✅ issue, hold, present, verify; issuer key certified by X.509; type metadata at `/vct/{Type}` | `issueDcSdJwt`, `issuerX5c` |
| W3C **VC-JOSE-COSE** (`jwt_vc_json`, typ `vc+jwt`) | W3C Recommendation | ✅ issue, hold, present in a VP JWT | `src/lib/formats.js` `vpJwt` |
| W3C **VC Data Integrity** 1.0 (`ldp_vc`) with `eddsa-jcs-2022`, `ecdsa-jcs-2019` | W3C Recommendations | ✅ issue, hold, present in a VP with a Data Integrity proof (challenge + domain) | `addProof`, `verifyProofs` |
| Post-quantum hybrid proof set: Ed25519 + **ML-DSA-44** (`mldsa44-jcs-2024`) | FIPS 204 final; cryptosuite is a W3C CCG draft | ✅ optional (`PQ_HYBRID=true`), JSON-LD only; marked experimental | `src/lib/jose.js` (ML-DSA via `@noble/post-quantum`) |
| ISO/IEC 18013-5 / 23220 **mdoc** (`mso_mdoc`) | ISO standard; required by HAIP 1.0 | ✅ issue (MSO, COSE ES256, `x5chain`, Token Status List), hold, present (DeviceResponse, device signature over the OpenID4VP session transcript, element-by-element disclosure), verify; doctype `in.gov.dgft.btn.<Type>.1`; cross-checked with `@auth0/mdl` | `src/lib/mdoc.js` |
| VC Data Integrity with RDF canonicalisation: `eddsa-rdfc-2022`, `ecdsa-rdfc-2019` (verify), **Ed25519Signature2020** | W3C Recommendation / widely deployed (MOSIP Inji, Sunbird RC) | ✅ issue (per offer or `LDP_CRYPTOSUITE`) and verify; bundled contexts; cross-checked with Digital Bazaar | `addProofRdfc`, `src/lib/contexts.js` |

Every format goes through one verification pipeline (`src/services/verify.js` `verifyCredential`): signature → issuer binding → disclosure digests → holder binding → validity → schema → trust registry → status.

## 2. Status (revocation and suspension)

| Standard | Here |
|---|---|
| W3C **Bitstring Status List** 1.0 | ✅ `/issuers/{slug}/status/{revocation\|suspension}` (W3C formats) |
| IETF **Token Status List** (`statuslist+jwt`, 2 bits: valid / revoked / suspended) | ✅ `/issuers/{slug}/token-status` (SD-JWT VC); signed with the issuer's X.509-certified key |
| Supersession of versioned credentials | ✅ BTN extension: `CredentialRegistryEntry` / `credential_registry` claim |

## 3. Issuance: OpenID for Verifiable Credential Issuance 1.0 (Final, Sept 2025)

| Feature | Here |
|---|---|
| Credential Issuer Metadata at `/.well-known/openid-credential-issuer/{path}` (and legacy suffix path) | ✅ one configuration per type × format (`InvoiceCredential`, `InvoiceCredential.dc+sd-jwt`, `.jwt_vc_json`, `.ldp_vc`) |
| Credential Offer by value / `credential_offer_uri`, `openid-credential-offer://` | ✅ |
| **Pre-authorized code** grant, with **Transaction Code (PIN, `tx_code`)** | ✅ issuer kit "Protect with a one-time PIN" |
| **Authorization code** grant with `issuer_state` | ✅ test issuer treats possession of the offer as sign-in; a real issuer shows its own login |
| **PAR** (RFC 9126, required), **PKCE S256** (RFC 7636) | ✅ `/par`, `/authorize`, `/token` |
| **DPoP** sender-constrained tokens (RFC 9449) | ✅ token bound to the wallet's ephemeral key; `ath` checked at the credential endpoint; jti replay store |
| Authorization Server Metadata (RFC 8414) | ✅ `/.well-known/oauth-authorization-server/issuers/{slug}` |
| **Wallet attestation** (OAuth Client Attestation: `OAuth-Client-Attestation` + `-PoP`) | ✅ this server is a wallet provider (`did:web:…:wallet-provider`); issuers accept trusted providers (`WALLET_PROVIDERS`), can require it (`REQUIRE_WALLET_ATTESTATION=true`) |
| **Nonce endpoint** (`c_nonce`, single use) | ✅ `/nonce` |
| Proof of possession `jwt` (`openid4vci-proof+jwt`), holder key by `kid` (DID) or `jwk` | ✅ |
| **Batch issuance** (`proofs.jwt[]`, up to 10) | ✅ wallet keeps extra copies and uses a different one per share (fewer linkable signatures) |
| **Deferred issuance** (`transaction_id`, `/deferred_credential`) | ✅ wallet polls automatically every minute; "Check now" on the Receive screen |
| **Notification endpoint** (`credential_accepted` / `deleted` / `failure`) | ✅ wallet notifies after storing |
| Key attestation (hardware-backed keys) | ⬜ needs a device; see section 9 |

Try it: Issuer console → "Issue a credential" → choose formats, PIN, deferred → Receive screen → "Options".

## 4. Presentation: OpenID for Verifiable Presentations 1.0 (Final, July 2025)

| Feature | Here |
|---|---|
| Signed request object by reference (`request_uri`, typ `oauth-authz-req+jwt`) | ✅ |
| `request_uri_method=post` with `wallet_nonce` and `wallet_metadata` | ✅ |
| **DCQL** with `credential_sets` (format alternatives), `claim_sets` (optional claims), `values`, `meta.vct_values` / `type_values` | ✅ `src/lib/dcql.js` |
| Client identifier prefixes: `decentralized_identifier` (DID), **`x509_san_dns`**, **`x509_hash`**, **`openid_federation`** (trust chain to the BTN trust anchor), `redirect_uri` (unsigned, shown as unverified) | ✅ (`verifier_attestation` ⬜) |
| Request by value (parameters in the link), wallet `authorization_endpoint` (`/wallet/authorize`), EU link schemes, same-device `redirect_uri` | ✅ see [INTEROPERABILITY.md](INTEROPERABILITY.md) |
| Response modes `direct_post` and **`direct_post.jwt`** (JWE ECDH-ES + A128GCM/A256GCM to the verifier's ephemeral key) | ✅ |
| **Transaction data** (holder signs the financing application into the KB-JWT: `transaction_data_hashes`) | ✅ BTN type `btn_financing_v1` |
| `vp_token` as an object of arrays per query id | ✅ |
| DIF **Presentation Exchange 2.0** (older verifiers; `presentation_submission`) | ✅ common subset |
| **SIOPv2** (sign in with the wallet, `id_token`) | ✅ as company DID or person sub-DID |
| W3C **Digital Credentials API** (`openid4vp-v1-signed`, `dc_api` / `dc_api.jwt`, `expected_origins`) | 🟡 verifier side (button appears when the browser supports it). This web wallet cannot register as an OS wallet. |
| HAIP 1.0 (Final, Dec 2025) profile | 🟡 the building blocks are here (see section 8); not yet self-certified |

## 5. Identifiers and keys

| Standard | Here |
|---|---|
| `did:web` (issuers, verifiers, wallets, people, registry, trust anchor, wallet provider) | ✅ DID documents list Ed25519 (`#key-1`), P-256 (`#key-p256`) and ML-DSA (`#key-pq`) keys |
| `did:key` (Ed25519 `z6Mk…`, P-256 `zDn…`), `did:jwk` | ✅ resolved locally; accepted as holder keys |
| JWK thumbprint (RFC 7638), JCS (RFC 8785), JWS (RFC 7515), JWE (RFC 7516/7518) | ✅ own implementation in `src/lib/jose.js`, tested against RFC vectors |
| `did:webvh`, KERI / `did:keri`, GLEIF vLEI | ⬜ section 9 |

## 6. Trust

| Standard | Here |
|---|---|
| BTN trust registry (issuer × credential type) | ✅ `/api/trust`, used by every verification |
| ToIP **Trust Registry Query Protocol (TRQP) v2.0** | ✅ `/trqp/metadata`, `POST /trqp/authorization` (`issue`, `verify`, `provide-wallet`, `anchor`), `POST /trqp/recognition` |
| **OpenID Federation 1.0** | ✅ Trust Anchor at `/.well-known/openid-federation`; entity configurations for each issuer, verifier and the wallet provider; `/federation/fetch`, `/list`, `/resolve`, `/trust_mark_status`; trust mark `btn-trusted-issuer` for listed issuers; chain verification (`verifyTrustChain`) |
| DIF **Well-Known DID Configuration** (Linked Domains) | ✅ `/.well-known/did-configuration.json`; `LinkedDomains` service in DID documents |
| X.509 PKI | 🟡 a **test** CA signs issuer and verifier certificates. Production: replace with BTN / DGFT roots (`X509_TRUSTED_ROOTS`, `X509_TRUST_TEST_CA=false`) or an ETSI trusted list |
| EU trusted lists (ETSI TS 119 612), access / registration certificates | ⬜ section 9 |

Try it: admin → **Open protocols** (live chain and linked-domain checks, TRQP query form).

## 7. Trade and BTN

| Standard | Here |
|---|---|
| **UN Transparency Protocol**: Digital Identity Anchor | ✅ credential type `DigitalIdentityAnchor` (DGFT links IEC ↔ DID); a public copy is published at `/untp/documents/{id}` |
| UNTP Digital Traceability Event | ✅ Customs publishes a `move` event for a shipping bill at LEO / EGM (issuer console button) |
| UNTP Identity Resolver (ISO/IEC 18975 style, RFC 9264 linkset) | ✅ `/idr/iec/{IEC}` |
| UNTP Digital Product Passport, Conformity Credential, Facility Record | ⬜ (fit the LabSetu / QCI work; add as credential types) |
| BTN events (`btn-event+jwt`), Consent Registry, financing lock | ✅ [BTN-EVENTS.md](BTN-EVENTS.md) |
| BTN consent receipts (`btn-consent+jwt`, ISO/IEC TS 27560 shape) | ✅ [CONSENT-AND-SHARING.md](CONSENT-AND-SHARING.md) |

## 7b. Web apps and back offices

| Standard | Here |
|---|---|
| **W3C VC API** | ✅ `/vc-api/credentials/verify`, `/presentations/verify`, `/credentials/issue`, `/credentials/status` |
| Web SDK (`/sdk/btn-wallet.js`) | ✅ Digital Credentials API, wallet-app links, https wallet links, QR |
| Camera QR scanning, universal import / export | ✅ |

## 7c. Post-quantum and security standards

| Standard | Here |
|---|---|
| **FIPS 204 ML-DSA** (44 / 65 / 87) | ✅ companion signatures (RFC 7515 General JWS), credential anchors, checkpoints; ML-DSA-44 in JSON-LD hybrid proofs |
| **FIPS 205 SLH-DSA** (SHA2-128s) | ✅ registry checkpoints |
| **FIPS 203 ML-KEM** via **X-Wing** (draft-connolly-cfrg-xwing-kem) | ✅ JWE for encrypted answers (BTN profile name `X-Wing`) |
| **X25519MLKEM768** TLS (draft-ietf-tls-ecdhe-mlkem) | ✅ outbound; inbound with `TLS_CERT_FILE` |
| **CycloneDX 1.6 CBOM** | ✅ `/api/admin/security/cbom` |
| **W3C WebAuthn L3 / FIDO2 passkeys** | ✅ sign-in and step-up |
| Details | [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md) |

## 7d. European business wallets (WE BUILD)

| Standard / decision | Here |
|---|---|
| WE BUILD attestation rulebooks (SD-JWT VC schemas, vct) | ✅ 15 types, own vct, `GET /catalogue` (TS11 shape, TrustAuthority with trust marks) |
| SC5 eInvoice attestation, IR-EI-01…09 | ✅ checks in the wallet and on delivery |
| ADR credential offer endpoint, EAA exchange automation | ✅ offer endpoint, owner rules |
| ADR mutual identification; ETSI TS 119 475 registration certificates (`rc-wrp+jwt`) | ✅ `verifier_info`: registration_cert, btn_identity / ebwoid, ebw_wallet_unit |
| ETSI TS 119 602 List of Trusted Entities | ✅ `/trust/lote.json` (+ signed) |
| draft-johansson-authzen-trust (AuthZEN) | ✅ `/trust/evaluation` |
| ETSI EN 319 522 registered delivery evidence | ✅ evidence shape, not a qualified service |
| SIOPv2 JWK thumbprint subject (pairwise) | ✅ |
| Details | [WEBUILD-ALIGNMENT.md](WEBUILD-ALIGNMENT.md) |

## 8. HAIP 1.0 checklist (EU wallet profile)

| HAIP requirement | Here |
|---|---|
| SD-JWT VC (`dc+sd-jwt`) | ✅ |
| ES256 | ✅ |
| Issuer key in `x5c` | ✅ (test CA) |
| Authorization code + PAR + PKCE | ✅ |
| DPoP | ✅ |
| Wallet attestation | ✅ |
| Nonce endpoint | ✅ |
| Token Status List | ✅ |
| DCQL | ✅ |
| `x509_san_dns` / `x509_hash` verifiers | ✅ |
| `direct_post.jwt` encrypted responses | ✅ |
| DC API | 🟡 verifier only |
| mdoc | ✅ |
| Key attestation / WSCD | ⬜ |
| EU trust lists and certificates | ⬜ |
| OIDF conformance self-certification | ⬜ not yet run (needs a public deployment; see below) |

**To self-certify:** deploy on a public HTTPS domain, then run the OpenID Foundation conformance suite (OpenID4VCI 1.0 + HAIP, OpenID4VP 1.0 + HAIP) against the issuer kit, the verifier kit and the wallet, fix any findings, and publish the results.

## 9. Not built yet, and why

| Standard | Why not now | What it would take |
|---|---|---|
| **BBS cryptosuite** (unlinkable selective disclosure) | W3C CR waiting for the IETF BBS signature scheme to be final. | Add `bbs-2023` when final; needs RDF canonicalisation |
| **Key attestation** / secure hardware (WSCD) | A web wallet has no hardware key store. | Native mobile wallet (Android StrongBox / iOS Secure Enclave) |
| **Bluetooth / offline** (ISO 18013-5 proximity, OpenID4VP over BLE) | Browsers cannot do it. | Native app |
| **DIDComm v2**, Aries, AnonCreds | Different ecosystem (Hyperledger Indy); not used by OpenID4VC, EU or Inji. | Bridge only if a partner needs it |
| W3C **CHAPI** | Needs a third-party mediator site; the web SDK and DC API cover the same need. | — |
| **did:webvh**, **KERI** / vLEI | BTN uses did:web hosted by DGFT. KERI fits the bill of lading (transferable records) design. | Resolver + key event log; separate design paper |
| EU **trusted lists**, access and registration certificates, PID | Legal and governance, not code. | EU agreement; then load the lists as roots |

## 10. Where to change things

| Setting | Meaning |
|---|---|
| `DEFAULT_CREDENTIAL_FORMAT` | Format offered when the issuer does not choose (default `vc+sd-jwt`) |
| `PQ_HYBRID` | Add an ML-DSA-44 proof to JSON-LD credentials |
| `REQUIRE_WALLET_ATTESTATION`, `WALLET_PROVIDERS`, `WALLET_CLIENT_ID` | Wallet attestation policy |
| `X509_TRUSTED_ROOTS`, `X509_TRUST_TEST_CA` | X.509 trust roots |
| `RECOGNIZED_REGISTRIES`, `FEDERATION_ANCHOR_KIDS` | TRQP recognition and pinned federation anchor keys |
| `BTN_REGISTRY_URL`, `BTN_EVENTS`, `ENABLE_BTN_REGISTRY` | BTN events |
