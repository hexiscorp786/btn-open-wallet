# Interoperability with EU Digital Identity (EUDI) Wallets

Researched 27 November 2026 from the public GitHub organisation `eu-digital-identity-wallet`, the ARF site (eudi.dev) and the OpenID HAIP specification. Items marked *(secondary source)* come from national or consortium documentation, not from the EU repositories themselves; verify them against the primary specification before relying on them.

## Short answer

> **Update (27 Nov 2026, later the same day): most of the profile gap below is now closed.** BTN Open Wallet now issues and presents **IETF SD-JWT VC (`dc+sd-jwt`) with ES256 and an X.509 `x5c` chain**, runs the **authorization code flow with PAR, PKCE and DPoP**, sends a **wallet attestation**, uses the **nonce endpoint**, publishes a **Token Status List**, understands **DCQL** fully, accepts **`x509_san_dns` / `x509_hash`** verifiers and answers with **`direct_post.jwt`** encryption. The HAIP checklist is in [PROTOCOLS.md §8](PROTOCOLS.md#8-haip-10-checklist-eu-wallet-profile).
>
> **Update (November 2026):** ISO **mdoc** is now built and cross-checked against `@auth0/mdl`, and the wallet accepts EU link schemes (`eudi-openid4vp://`, `haip-vp://`). See [INTEROPERABILITY.md](INTEROPERABILITY.md).
>
> **Still missing for a certified EU wallet to work with it:** hardware **key attestation**, EU **trusted lists and access / registration certificates** (a legal step), and a run of the **OpenID Foundation conformance suite** on a public deployment.

The original analysis (before that work) follows, so the reasoning stays visible.

**Was: not interoperable.** The two share the same family of standards (OpenID4VCI, OpenID4VP, SD-JWT, DCQL, key binding), so the distance was a **profile gap, not a different architecture**.

## 1. What the EU wallet ecosystem uses

| Area | What the EU repositories and specs say |
|---|---|
| Framework | Architecture and Reference Framework (ARF), v3.0.0 released 21 July 2026 (eudi.dev). Legal basis: Regulation (EU) 910/2014 as amended by 2024/1183 |
| Credential formats | **ISO/IEC 18013-5 mdoc** (`mso_mdoc`) and **IETF SD-JWT VC** (`dc+sd-jwt`). The reference PID issuer supports both and states the **W3C VC Data Model is not supported** |
| Issuance | **OpenID4VCI 1.0**, **authorisation code flow with DPoP**, nonce endpoint, batch issuance, JWT or attestation proofs with **key attestation** required; **pre-authorised code not supported** in the reference issuer. Wallet Unit Attestation per ARF TS3; ETSI TS 119 472-3 |
| Presentation | **OpenID4VP 1.0**, **DCQL**, signed request (JAR), `direct_post` and **`direct_post.jwt` (encrypted, ECDH-ES)**, client id prefixes `x509_san_dns`, `x509_hash`, `pre-registered`; optional `haip` profile |
| Interoperability profile | **OpenID4VC HAIP 1.0** (final, December 2025) |
| Proximity | ISO/IEC 18013-5 (mdoc data model library in the repos) |
| Trust | **X.509** access certificates for relying parties and registration certificates for intended use; **EU Trusted Lists (ETSI TS 119 612)** *(secondary source)*; ETSI TS 119 411-8 access certificate policy *(secondary)* |
| Status | **IETF Token Status List** (HAIP requires `status_list` for SD-JWT VC) |
| Selective disclosure | SD-JWT (RFC 9901) and mdoc selective disclosure |

### HAIP 1.0 in one list
ES256 (ECDSA P-256) mandatory; SHA-256; format ids `dc+sd-jwt` and `mso_mdoc`; issuance by authorisation code with PKCE and DPoP; wallet attestation and key attestation; `x5c` X.509 key resolution (trust anchor not included, no self-signed); presentation with DCQL, `x509_hash` client id, signed request by reference, `direct_post.jwt`; W3C Digital Credentials API support; Token Status List with unlinkable status indexes; key-binding JWT on every presentation.

## 2. Same family, different profile

| Area | EU / HAIP | BTN Open Wallet today | Gap |
|---|---|---|---|
| Selective disclosure | SD-JWT RFC 9901 | SD-JWT RFC 9901 | **None** |
| Holder binding | `cnf` + KB-JWT | `cnf` + KB-JWT | **None** |
| Protocol family | OpenID4VCI / OpenID4VP 1.0 | OpenID4VCI / OpenID4VP (profile) | Profile differences |
| Query language | DCQL | DCQL subset | Medium |
| Credential data model | SD-JWT VC (`dc+sd-jwt`) or mdoc | W3C VC 2.0 secured as `vc+sd-jwt` | **High** (different payload shape and type id) |
| Signature algorithm | **ES256 mandatory** | Ed25519 only | **High** (but small to add) |
| Issuer key discovery | X.509 `x5c` chain to a trust anchor | `did:web` DID document | **High** |
| Issuance grant | Authorisation code + PKCE + DPoP + attestations | Pre-authorised code only | **High** |
| Verifier identity | `x509_hash` / access certificate | Bare `did:web` as client id | **High** |
| Response | Encrypted `direct_post.jwt` (ECDH-ES) | Plain `direct_post` | Medium |
| Status | Token Status List | W3C Bitstring Status List | Medium (both are bit lists) |
| Trust | EU Trusted Lists, registrars, registration certificates | Local registry or simple HTTP contract | **Policy gap** |
| Device APIs | DC API, proximity (ISO 18013-5) | Web wallet only | Out of scope for now |

## 3. What does work today
- **Wallet to wallet** (ask and move) works between wallets that share our profile. See [WALLET-TO-WALLET.md](WALLET-TO-WALLET.md). An EU wallet is not in that group yet.
- Another wallet or verifier that speaks **plain OpenID4VCI/VP with `did:web`, EdDSA and W3C-VC-in-SD-JWT** can exchange credentials with it. That is mostly other W3C-VC-style stacks, not EUDI-certified wallets.
- The EU reference code is open (Apache-2.0 services, EUPL-1.2 apps), so it can be used as a **test counterpart** while we build the HAIP mode.

## 4. Roadmap to an EU-compatible "HAIP mode"
Do these behind a configuration switch so the current did:web profile keeps working.

1. **ES256 keys** next to Ed25519 (key store and JWT code). Smallest step; unlocks everything else.
2. **SD-JWT VC format** (`dc+sd-jwt`, `vct`, flat claims) as an alternative to the W3C VC payload.
3. **X.509 issuer and verifier identity**: `x5c` in headers, certificate chain validation against configured trust anchors, `x509_hash` client id.
4. **OpenID4VCI authorisation-code flow** with PKCE, DPoP, nonce endpoint, wallet and key attestation.
5. **OpenID4VP**: full DCQL, signed request by reference, **`direct_post.jwt`** with ephemeral ECDH-ES keys.
6. **Token Status List** alongside the Bitstring Status List.
7. **Conformance and cross-testing** against the EU reference issuer and verifier and the OpenID Foundation conformance suite. Publish results.
8. Done: mdoc (issue, present, verify). Later: wallet-side Digital Credentials API, proximity (native app).

## 5. The part code cannot fix
- **Trust.** EU wallets rely on EU trusted lists and registrar-issued certificates. An Indian issuer or verifier is not in those lists unless a cross-recognition arrangement is agreed. Likewise our wallet would not be a **certified EUDI wallet**; it can only be a wallet that speaks compatible protocols.
- **Credential meaning.** The EU defines PID and attestation rulebooks. Indian trade credentials (IEC, DSA, invoice, shipping bill) need agreed schemas and a legal recognition basis on both sides before an EU party can rely on them.
- **Assurance level.** HAIP is a technical profile and does not by itself reach the eIDAS "High" assurance level.

## 6. Primary sources
- https://github.com/eu-digital-identity-wallet (organisation; PID issuer, verifier endpoint, wallet provider, libraries)
- https://github.com/eu-digital-identity-wallet/eudi-srv-pid-issuer
- https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint
- https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework and https://eudi.dev
- https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html
