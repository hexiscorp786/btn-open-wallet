# Open standards used

BTN Open Wallet is built on published, vendor-neutral standards, so any other wallet, issuer or verifier that follows them can work with it. Nothing in the credential or sharing formats is proprietary.

The table says exactly how each standard is used and how closely. "Full" means we follow the specification for the parts we use; "Profile" means we use it in a deliberately narrower or slightly different way (see the notes below the table).

| Area | Standard | Body | How it is used here | Conformance |
|---|---|---|---|---|
| Credential data model | **Verifiable Credentials Data Model 2.0** | W3C Recommendation | Every credential payload: `@context`, `type`, `issuer`, `validFrom/validUntil`, `credentialSubject`, `credentialStatus` | Full for the model; contexts for our own types are not published as JSON-LD (see notes) |
| Securing credentials | **Securing VCs using JOSE and COSE** | W3C Recommendation | Credentials are JOSE-secured (media type `vc+sd-jwt`) | Full |
| Selective disclosure | **SD-JWT, RFC 9901** (incl. Key Binding JWT) | IETF, Proposed Standard, Nov 2025 | Salted disclosures, `_sd` digests with decoys, `cnf` holder key, `kb+jwt` with `aud`, `nonce`, `sd_hash` | Full |
| Signatures and keys | **JWS RFC 7515, JWK RFC 7517, JWT RFC 7519, EdDSA/Ed25519 RFC 8037 and RFC 8032** | IETF | All signatures are EdDSA (Ed25519); keys published as JWK | Full |
| Proof of possession | **RFC 7800** (`cnf` claim) | IETF | Credential is bound to the wallet's key | Full |
| Identifiers | **Decentralized Identifiers (DID) Core 1.0** and the **`did:web` method** | W3C Recommendation / W3C CCG | Identities of wallets, signers, issuers, verifiers; DID documents served over HTTPS | Full |
| Revocation / suspension | **Bitstring Status List v1.0** | W3C Recommendation | Signed status list credentials, 131,072 bits, `revocation` and `suspension` purposes | Full |
| Issuance protocol | **OpenID for Verifiable Credential Issuance (OpenID4VCI) 1.0** | OpenID Foundation, Final | Credential offer, pre-authorised code grant, token endpoint, credential endpoint with JWT proof of possession | **Profile** |
| Presentation protocol | **OpenID for Verifiable Presentations (OpenID4VP) 1.0** | OpenID Foundation, Final | Signed request object (`oauth-authz-req+jwt`), `request_uri`, DCQL query, `direct_post` response, `vp_token` | **Profile** |
| Data validation | **JSON Schema** | IETF/JSON Schema org | Each credential type's schema checked on receipt (Ajv) | Full |
| Transport / web | HTTPS (RFC 9110), OAuth 2.0 token request format (RFC 6749 §4.1.3 style) | IETF | All APIs | Full |
| QR codes | ISO/IEC 18004 | ISO | Offer and request links | Full |

## Where we differ from the full specifications (profile notes)

These are intentional simplifications for a first working reference. Each is a good first contribution if you want to close the gap.

**OpenID4VCI**
- Only the **pre-authorised code** flow is implemented (no authorisation-code flow, no transaction code).
- The `c_nonce` comes in the token response, not from a separate Nonce Endpoint.
- Only the `jwt` proof type with `did:web` key identifiers. No key attestation.
- The credential response returns both the 1.0 shape (`credentials: [{credential}]`) and the earlier single `credential` field. The request accepts `proofs.jwt[0]` or the earlier `proof.jwt`.
- Credential format identifier is `vc+sd-jwt` (W3C secured credential); `dc+sd-jwt` (IETF SD-JWT VC) is not issued.
- Metadata is served at `/.well-known/openid-credential-issuer` under the issuer path and carries only the fields the wallet needs.

**OpenID4VP**
- `client_id` is the bare verifier DID, not the `decentralized_identifier:` prefixed form. The request is signed with a key found by resolving the DID (same trust idea, different label).
- The query is a **small subset of DCQL** (`credentials[]` with `id`, `type`, `claims[]`, `required`), not the full `format`/`meta`/`credential_sets` structure.
- `direct_post` only (no DC API, no `direct_post.jwt` encrypted response).
- Responses carry extra parameters, `wallet_did` and `consent_id`, which are our additions.
- The wallet does not do OpenID4VP wallet metadata discovery.

**W3C VC contexts**
- Credentials include the W3C v2 context. Our own types (IECDIACredential etc.) are described by a JSON Schema held in the type registry (checked by the wallet on receipt), not by a published JSON-LD context. This is valid for JOSE-secured credentials, but means no linked-data processing of our custom terms.

**Custom extension (not a standard)**
- `CredentialRegistryEntry` status entries (superseded, notes raised against an invoice) are our extension. They are ordinary `credentialStatus` entries with a custom `type`, so a verifier that does not know the type ignores them. The shape is documented in `API.md`.

**Not implemented (yet)**
- OpenID Federation / ETSI trust lists for issuer trust (a simple trust-registry HTTP contract is used instead, see `DEVELOPER-GUIDE.md`).
- OAuth Token Status List (IETF draft). We chose the W3C Bitstring Status List because credentials are W3C VCs.
- ISO/IEC 18013-5 mdoc, W3C Digital Credentials API, WebAuthn passkeys, OpenID4VC High Assurance Interoperability Profile (HAIP).

## Why these choices

- **W3C VC 2.0 + SD-JWT**: the same format works with verifiers that do not need linked data, and SD-JWT gives selective disclosure with plain JSON and signatures that every JOSE library already supports.
- **did:web**: the simplest DID method to run. Anyone with a web domain can publish an identity; there is no ledger to operate. The cost is that trust depends on DNS and TLS, so the domain must be stable (see the warning in `DEPLOYMENT.md`).
- **OpenID4VCI/VP**: the protocols the wider wallet ecosystem (including EU wallets) is converging on, so credentials and requests are not tied to this application.
- **Bitstring Status List**: privacy-preserving (a verifier fetches the whole list, so the issuer cannot tell which credential is being checked), and cacheable.

## Checking conformance

- `examples/walkthrough.mjs` shows the SD-JWT issue, present and verify cycle in one file.
- `test/crypto.test.js` covers tamper, replay and wrong-holder cases against the SD-JWT code.
- `test/e2e.test.js` runs the full OpenID4VCI and OpenID4VP flows over HTTP.
- None of this is a formal certification. Before relying on interoperability, test against the OpenID Foundation conformance suite and other vendors' wallets, and publish the results.

## Full protocol matrix
Formats, OpenID4VCI / OpenID4VP features, trust protocols, UNTP and the HAIP checklist are listed one by one in [PROTOCOLS.md](PROTOCOLS.md).

## Consent and BTN events
- **Consent receipts** (`btn-consent+jwt`) follow the structure of ISO/IEC TS 27560 consent records and the Kantara Consent Receipt, with BTN-specific terms (purpose codes, standing permission, retention, onward sharing, cross-border). The format is our own profile, published in [CONSENT-AND-SHARING.md](CONSENT-AND-SHARING.md#73-the-signed-consent-receipt).
- **Wallet inbox** is a DID service endpoint (W3C DID Core `service`), type `BTNWalletInbox` (our own type name).
- **BTN events** (`btn-event+jwt`) and registry receipts (`btn-receipt+jwt`) are JWS (RFC 7515) with Ed25519, signed by did:web keys. The event vocabulary is our own, published in [BTN-EVENTS.md](BTN-EVENTS.md); it can be mapped to UN/CEFACT and UNTP traceability events later.

## Wallet-to-wallet
Asking another wallet uses the same OpenID4VP profile as banks do, with the asking wallet's DID as `client_id`. Moving a credential uses a standard OpenID4VCI offer for the new wallet, preceded by a small **custom** step: a holder-signed `el-move-request+jwt` sent to the issuer's `reissue_endpoint`. That step is our own extension, not part of any standard. Details: [WALLET-TO-WALLET.md](WALLET-TO-WALLET.md).

## EU Digital Identity Wallet
For how this compares with the EU wallet ecosystem (ARF, HAIP, SD-JWT VC, mdoc, X.509 trust) and the roadmap to interoperate, see [EU-INTEROPERABILITY.md](EU-INTEROPERABILITY.md).
