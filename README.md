# BTN Open Wallet

**An open-source wallet for verifiable trade credentials, with consent-based sharing, built on open standards.**
It was designed for the *recourse-based invoice financing* pilot (Bharat Trade Net): an exporter holds the credentials that prove who they are, who may sign for them, and what they shipped, and shares only what a bank needs, only with their consent.

The wallet **stores, links, tracks and presents** credentials. It **never issues, edits or re-signs** them: issuers are other organisations. The financing application is a **separate verifier**. Anyone can read the code, run it, deploy it, and build their own issuer, verifier or wallet client against the same open standards.

[Open standards](docs/STANDARDS.md) · [Open protocols](docs/PROTOCOLS.md) · [**Interoperability**](docs/INTEROPERABILITY.md) · [**Security and quantum safety**](docs/SECURITY-ARCHITECTURE.md) · [**Plugins for web apps**](docs/PLUGINS.md) · [BTN events and registry](docs/BTN-EVENTS.md) · [Wallet-to-wallet exchange](docs/WALLET-TO-WALLET.md) · [EU wallet interoperability](docs/EU-INTEROPERABILITY.md) · [Consent-based sharing](docs/CONSENT-AND-SHARING.md) · [Flows](docs/FLOWS.md) · [Developer guide](docs/DEVELOPER-GUIDE.md) · [API](docs/API.md) · [Architecture](docs/ARCHITECTURE.md) · [Deployment](docs/DEPLOYMENT.md)

---

## Built on open standards

| What | Standards |
|---|---|
| Credential data model | **W3C Verifiable Credentials 2.0** |
| Securing a credential (5 formats) | **SD-JWT (RFC 9901)** as `vc+sd-jwt`; **IETF SD-JWT VC** (`dc+sd-jwt`, EU / HAIP); **ISO/IEC 18013-5 mdoc** (`mso_mdoc`, EU wallets); **VC-JOSE-COSE** (`jwt_vc_json`); **VC Data Integrity** JSON-LD (`ldp_vc`: `eddsa-jcs-2022`, `eddsa-rdfc-2022`, **Ed25519Signature2020** for MOSIP Inji / Sunbird RC, `ecdsa-jcs-2019`, optional post-quantum **ML-DSA-44** hybrid) |
| Keys and signatures | **EdDSA / Ed25519**, **ES256 / P-256**; post-quantum **ML-DSA-44/65/87 (FIPS 204)**, **SLH-DSA, all 12 sets (FIPS 205)**, **ML-KEM-512/768/1024 (FIPS 203)** with hybrids **X-Wing, ML-KEM-768+P-256, ML-KEM-1024+P-384**, experimental **FN-DSA** (draft FIPS 206); JWS, JWE, JWK, JWT; X.509 |
| Quantum safety | Hybrid ML-DSA companion signatures on consent receipts, events and webhooks; a post-quantum anchor for every credential; ML-DSA + SLH-DSA registry checkpoints; hybrid ML-KEM encrypted answers; hybrid ML-KEM TLS groups; CycloneDX CBOM; `PQ_PROFILE` for national guidance (NIST, NSA CNSA 2.0, EU, Germany, France, UK, Canada, Australia, India, Japan, Korea): see [docs/PQ-STANDARDS.md](docs/PQ-STANDARDS.md) |
| Against AI-agent and phishing attacks | Prompt-injection cleaning and flags, look-alike detection, **passkeys (WebAuthn)**, step-up for risky actions, scoped app / agent tokens with human approval, rate and velocity limits |
| Identifiers | **did:web**, **did:key**, **did:jwk** |
| Revocation and suspension | **W3C Bitstring Status List**, **IETF Token Status List** |
| Getting a credential | **OpenID4VCI 1.0**: pre-authorised code (+ PIN) and authorization code with **PAR, PKCE, DPoP**, **wallet attestation**, nonce endpoint, batch, deferred, notification |
| Showing a credential | **OpenID4VP 1.0**: **DCQL**, DID, **X.509** and **OpenID Federation** verifier identity, requests by reference or by value, EU link schemes (`haip-vp://`, `eudi-openid4vp://`, `mdoc-openid4vp://`), same-device return (`redirect_uri`), **encrypted answers** (`direct_post.jwt`), **transaction data**, `request_uri_method=post`; **Presentation Exchange 2.0**; **SIOPv2** sign-in; **W3C Digital Credentials API** (verifier side) |
| Trust | BTN trust registry, **ToIP TRQP v2.0**, **OpenID Federation 1.0** (trust anchor, trust marks), **DID Configuration** (linked domains) |
| Trade | **UN Transparency Protocol** (identity anchor, traceability events, identity resolver), BTN events and consent receipts |
| Credential shapes | **JSON Schema**, SD-JWT VC type metadata |
| Web apps and back offices | **Plugins**: web SDK and web components (Digital Credentials API, wallet-app links, pop-up, QR), connected-app / AI-agent API with signed webhooks, **W3C VC API**, wallet metadata, camera QR scanning, universal import / export |

Every standard, its status, where the code is and what is not built yet: **[docs/PROTOCOLS.md](docs/PROTOCOLS.md)**. Which wallets, issuers, verifiers and apps it works with, and how to connect yours: **[docs/INTEROPERABILITY.md](docs/INTEROPERABILITY.md)**. Cross-checked in both directions against independent libraries (`@auth0/mdl`, OpenWallet Foundation `sd-jwt-js`, Digital Bazaar data-integrity): `npm run interop:check`. How each is used: [docs/STANDARDS.md](docs/STANDARDS.md). Nothing here is proprietary.

## What it covers

**For the exporter (wallet)**
- Holds the four credentials: **IEC DIA**, **DSA** (document signing authorisation, held by one named person), **Invoice VC**, **Shipping Bill VC**; plus **credit notes**, **debit notes** and payment records as separate credentials.
- **Links** credentials by IEC, invoice number and shipping bill number; shows the **derived net value** after notes (the invoice itself is never changed).
- **Versions**: a correction is a new credential that supersedes the old one; history is kept; the old one can no longer be shared.
- **Status**: watches revocation, suspension, expiry and supersession; alerts the owner; checks again just before every share.
- **Wallet-to-wallet exchange**: *ask* another wallet for details (it consents and shares only what it chooses), and *move* a credential to another wallet (the issuer re-issues; the old copy is revoked). A VC cannot simply be copied because it is locked to one wallet's key. See [docs/WALLET-TO-WALLET.md](docs/WALLET-TO-WALLET.md).
- **Consent-based sharing (Verifiable Presentations)**: shows who is asking and why, lets the person choose exactly which details to reveal, and on what terms. See [docs/CONSENT-AND-SHARING.md](docs/CONSENT-AND-SHARING.md).
- **Three kinds of consent**: *just this once*, *for a set period* (from–to), and *standing permission* (the bank may ask again up to N times; the wallet answers automatically through its inbox and tells the holder). Each records purpose code, retention, third-party and cross-border permission, and change notices, and produces a **signed consent receipt** (`btn-consent+jwt`) signed by the person who consented. Withdraw any time.
- **Create a proof yourself**: pick credentials and details, a recipient (or anyone with the link), a period and a view limit; share a link or QR; anyone can check it on a public page.
- **BTN events**: every step (credential received, status change, consent granted / used / withdrawn, shared, verified, financing requested / financed / closed) is a **signed BTNTradeEvent** sent to the BTN Event Registry, with a signed receipt. References and fingerprints only. See [docs/BTN-EVENTS.md](docs/BTN-EVENTS.md).
- **Reference BTN registry** built in: one hash-chained event log, a Consent Registry ("is this consent still active?") and a document state that **locks an invoice against double financing across banks**.
- **Consent and authority are separate**: the person must consent *and* be the holder of the DSA to sign.
- **Team**: owner, signer, viewer roles; each person has their own sub-DID.
- **Tamper-evident audit trail**.

**As a European-style business wallet (aligned with the [WE BUILD](https://github.com/webuild-consortium) EU pilot)** — see [docs/WEBUILD-ALIGNMENT.md](docs/WEBUILD-ALIGNMENT.md)
- **15 WE BUILD credential types** with their own `vct` (EBWOID, eInvoice attestation, payment terms, VAT ID, IBAN, UBO, ESG, approved supplier …), plus a TS11-shaped **credential catalogue**.
- **eInvoice integrity rules IR-EI-01…09**: the invoice file must match its attestation's hash, VAT must add up, no duplicates, correct correction lifecycle.
- **Credential offer endpoint**: other businesses' systems can push credentials to the wallet; **owner rules** decide what is accepted or shared automatically.
- **BTN Directory**: find a business's wallet by IEC, GSTIN, LEI or EUID, only if it proves the identifier; cannot be scraped.
- **Mutual identification**: the requester proves its business identity; **registration certificates** (ETSI TS 119 475) show what a bank may ask for, and the wallet flags over-asking.
- **Registered delivery of documents** with signed evidence (ETSI EN 319 522 style); **List of Trusted Entities** (ETSI TS 119 602); **AuthZEN** trust evaluation; **pairwise sign-in**; **self-issued** attestations.

**For building and testing (included, switch off in real use)**
- **Issuer test kit**: plays DGFT, a DSA authority, the invoice source, Customs and a bank, issuing real credentials with status lists.
- **Verifier test kit**: plays the financing interface: signed requests, full verification, cross-checks (same IEC, signer is a delegate, DSA scope and limit, shipping bill linked and cleared, notes on record, duplicate financing).

**For other parties (open API)**: public DID documents (wallets advertise a `BTNWalletInbox` service), BTN registry endpoints, proof links, OpenID4VCI and OpenID4VP endpoints, status lists, signed notices. Spec: [docs/openapi.yaml](docs/openapi.yaml).

## How it fits together

```mermaid
flowchart LR
  I1[DGFT] & I2[DSA authority] & I3[GSTN e-invoice] & I4[Customs] -->|OpenID4VCI<br/>SD-JWT credentials| W
  subgraph W[BTN Open Wallet]
    direction TB
    S[Store · version · link · status] --- C[Consent · authority · selective disclosure] --- A[Audit]
  end
  W -->|OpenID4VP<br/>consented, minimal presentation| V[Verifier: bank / financing app]
  W -. signed notice if allowed .-> V
  I1 & I2 & I3 & I4 -. status lists .-> W
  T[(Trust registry)] --> W
```

Step-by-step diagrams for every flow: [docs/FLOWS.md](docs/FLOWS.md).

## Try it in two minutes

```
git clone <this repository>
cd btn-open-wallet
npm install
npm start          # open http://localhost:3000
```
Sign in with `exporter@demo.example` or `signer@demo.example` (password `DemoPass#2026` in development). Or run `node examples/walkthrough.mjs` to see issue → selectively disclose → verify in one file with no server.

### Rehearse the whole journey
Use two browser windows (a normal one and a private one).
1. **Administrator** (`ADMIN_EMAIL` / `ADMIN_PASSWORD`) → **Issuer console** → *DGFT* → issue an *IEC DIA* → copy the **wallet link**.
2. **Exporter window** → open the link → *Add to my wallet*. Repeat for *DSA* (receive it as `signer@demo.example`), *Invoice VC* (GSTN) and *Shipping Bill VC* (Customs).
3. **Administrator** → **Bank / verifier console** → *Create a financing request* → copy the link.
4. **Signer window** → open the link → review who is asking, what is shown, what stays hidden → **Share**.
5. The bank console shows every check and **ready for credit review**.

Then try: a **credit note** (net value is derived), a **new version** of the invoice (old one is blocked), **revoke** the shipping bill (alert, sharing refused), share the same invoice **twice** (duplicate flagged), share as the **owner** instead of the signer (refused: only the DSA holder may sign).

## Deploy it

| Option | How |
|---|---|
| **One-click cloud (no terminal)** | Put the files in a GitHub repository, then in Render: *New → Blueprint → pick the repo → enter your email as ADMIN_EMAIL → Apply*. Read the generated passwords under *Environment*. Copy `MASTER_KEY` somewhere safe. |
| **Docker** | `docker compose up --build` (rehearsal) or use the `Dockerfile` with your own PostgreSQL. |
| **Any Node 20+ host** | `npm start` with the variables in `.env.example`. |

The same service is the website (`/`), the API (`/api`) and the standards endpoints. It can be installed on a phone or desktop as an app (web app manifest). Full guide, domains, TLS, operations: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

> **Set the final domain (`PUBLIC_URL`) before creating real wallets.** `did:web` identities are built from it; changing it later orphans every identity.

## Before real use

1. Set the final domain.
2. Switch off the rehearsal tools: `ENABLE_ISSUER_KIT=false`, `ENABLE_VERIFIER_KIT=false`, `SEED_DEMO=false`, and `ALLOW_SIGNUP` as needed.
3. Add the real issuers to the **Trust registry** (or point `TRUST_REGISTRY_URL` at yours).
4. Use a managed PostgreSQL with backups; back up `MASTER_KEY` separately.
5. Commission a security review and a legal / data-protection review.

## Honest limits

This is a working, tested **reference implementation**, not a certified product.
- Protocols follow OpenID4VCI/VP 1.0 and HAIP, and the formats are cross-checked against independent libraries; full end-to-end runs against other vendors' wallets and the OpenID Foundation conformance suite still need a public deployment ([interop status](docs/INTEROPERABILITY.md)).
- Private keys are encrypted in the database, not in an HSM/KMS (replaceable: `src/lib/keystore.js`); post-quantum code uses the audited `@noble/post-quantum` library, not a FIPS-validated module.
- Passkeys are built in; no single sign-on or email invitations yet.
- Single running instance (the status-refresh job has no cross-instance lock).
- Open policy questions from the concept note (who issues the DSA, where a financing event is recorded, what happens to a financed invoice if a DSA is withdrawn, legal terms of recourse) are deliberately **not** hard-coded. The test verifier keeps a simple duplicate-financing register only to demonstrate the check.
- Withdrawing consent cannot recall a presentation already delivered; it records the withdrawal and informs the verifier.
- Web wallet only (custodial: the service holds the entity's keys); no mobile app.

## Repository map

```
src/            server code: routes (HTTP) · services (behaviour) · lib (standards building blocks)
public/         the web app (plain JavaScript, no build step)
migrations/     database schema
test/           56 automated tests: full journey, every format and protocol, forged requests, replay, tampering, network safety
interop/        cross-checks against independent libraries (mdoc, SD-JWT VC, Data Integrity)
examples/       walkthrough.mjs, web-app/ (a bank website using the web SDK), sample credential type and request
docs/           standards, consent and sharing, flows, architecture, developer guide, API, OpenAPI, deployment
scripts/        documentation website builder; WE BUILD schema importer
vendor/webuild/ WE BUILD attestation schemas (Apache-2.0, see NOTICE)
.github/        CI (Node 20/22, PostgreSQL) and documentation-site workflow
```

## Documentation website and GitHub

A landing page (`site/index.html`) and every document are published by GitHub Pages; see [docs/GITHUB.md](docs/GITHUB.md) for setting up the repository, Pages, CI and one-click deploys.


The repository publishes its documentation as a website with GitHub Pages: *Settings → Pages → Source: GitHub Actions*. Locally: `npm run build:site` → `_site/`.

## Contributing, security, licence

[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · Licensed under the **Apache License 2.0** ([LICENSE](LICENSE)).
