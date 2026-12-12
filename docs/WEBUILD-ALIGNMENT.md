# WE BUILD alignment

[WE BUILD](https://www.webuildconsortium.eu/) is the EU Large Scale Pilot for **European Business Wallets**. Its open repositories on GitHub ([webuild-consortium](https://github.com/webuild-consortium)) hold architecture decisions (ADRs), conformance specifications, attestation rulebooks and schemas, trust-framework work, a QTSP group and an interop test bed.

BTN Open Wallet is a business wallet too. This page lists what we took from WE BUILD, where it lives in the code, and what we left out and why.

**In short:** an EU business wallet and a BTN wallet can now use the same credential types (same `vct`), find each other through a directory, identify each other before sharing, send credentials machine to machine, automate routine exchanges under owner rules, and exchange documents with signed delivery evidence.

## 1. Credential types (attestation rulebooks)

Source: `webuild-attestation-rulebooks-catalog` (Apache-2.0), SC5 eInvoicing rulebooks.

15 rulebook schemas are vendored in `vendor/webuild/schemas/` and turned into BTN credential types by `scripts/import-webuild-types.mjs` (output `src/data/webuild-types.json`). Each keeps WE BUILD's own type identifier, so EU wallets and verifiers recognise it.

| BTN type | WE BUILD vct | Notes |
|---|---|---|
| EBWOIDCredential | `uri:eu.ebw.oid.1` | Business wallet owner identification. `id` (EUID) is stored as `euid` and sent as `id` in dc+sd-jwt (see 7) |
| EInvoiceAttestation | `eu.we-build:einvoice:1` | Binds an EN 16931 invoice by `invoicePayloadHash`; IR-EI rules (section 2) |
| PaymentTermsAttestation | `eu.we-build:paymentterms:1` | Due period, currency, Incoterm. Can be self-issued |
| CompanyInfoAttestation | `eu.we-build:companyinfo:1` | Can be self-issued |
| VATIDAttestation | `uri:eu.eudi.vat.3` | EU VAT. Indian equivalent: GSTIN in the IEC DIA |
| AuthorisedSignatoriesAttestation | `eu.we-build:authorisedsignatories:1` | Compare with BTN's DSA |
| BankAccountAttestation | `eu.we-build:iban-ov:1` | IBAN ownership verification |
| UBOAttestation, OwnershipAttestation, ControlAttestation | `eu.we-build:ubo:1`, `:ownership:1`, `:control:1` | KYC for trade finance |
| ESGCertificateAttestation | `eu.we-build:esgcertificate:1` | |
| ApprovedSupplierAttestation | `eu.we-build:approvedsupplier:1` | SC5 |
| AuthorizedServiceProviderAttestation | `eu.we-build:authorizedserviceprovider:1` | SC5 (accountant, e-invoicing provider) |
| DUNSAttestation | `eu.we-build:duns:1` | |
| SiteAttestation | `eu.we-build:site:1` | Can be self-issued |

Code: `src/lib/vct.js` (type ↔ vct map), `src/services/credentialTypes.js` (seeding, fixed values such as `attestation_legal_category`). An administrator can give any custom type its own vct too.

The **credential catalogue** at `GET /catalogue` follows the shape of EUDI TS11, including WE BUILD's `TrustAuthority` extension (`trustMarkId`, `trustMarkIssuers` for OpenID Federation, ADR *openid-federation-trust-marks*).

## 2. eInvoice attestation integrity rules (SC5)

`src/services/webuild.js` → `einvoiceChecks()` applies IR-EI-01 to IR-EI-09:

| Rule | Check |
|---|---|
| IR-EI-01 | Buyer in the attestation = the receiving wallet's proven identity (IEC, GSTIN, EUID …) |
| IR-EI-02 | Seller signature, trust and status (base verification) |
| IR-EI-03 | `invoicePayloadHash` = SHA-256 of the invoice file (exact bytes, or RFC 8785 for JSON) |
| IR-EI-04 | Invoice number present and not a duplicate from the same seller (quarantine) |
| IR-EI-05 | Issue date plausible |
| IR-EI-06 | Seller and buyer identifiers appear in the invoice file |
| IR-EI-07 | VAT total = sum of the VAT breakdown (exact decimal arithmetic) |
| IR-EI-08 | Evidence references carry a SHA-256 hash |
| IR-EI-09 | Corrections, cancellations and credit notes reference the original invoice |

Used in the wallet (`POST /api/wallets/:id/credentials/:cid/einvoice-check`) and automatically when an invoice arrives by registered delivery with its attestation.

## 3. Credential offer endpoint and automation (ADRs)

- Every wallet publishes a **credential offer endpoint** (`CredentialOfferEndpoint` in its DID document, `POST /wallets/:id/credential_offer`). Another business's system can push an OpenID4VCI offer there. An optional **offer secret** keeps spam out.
- **Owner rules** (ADR *EAA exchange automation*): "accept type T from issuer I automatically", and "share type T (these details) with business B automatically". Share rules are standing permissions with signed receipts, so they appear under *Permissions given* and can be withdrawn. Everything else waits for a person.

Code: `src/services/automation.js`.

## 4. BTN Directory (identification, discovery, connection)

Inspired by WE BUILD's digital directory and endpoint lookup service. `src/services/directory.js`.

- A wallet may list an identifier (IEC, GSTIN, LEI, EUID, DUNS) **only if it holds a valid credential that proves it**. The proof is re-checked on every lookup.
- Lookups are exact match only. No list, no search, one "not found" answer for unknown and not-allowed: the directory cannot be scraped.
- "Partners" entries answer only callers who prove who they are (a short JWT signed by their DID, `typ btn-directory-lookup+jwt`) and are on the owner's allow list.
- Identifier checks: GSTIN check digit, LEI ISO 7064 mod 97-10. ISO 6523 ICD codes where they exist (LEI 0199, DUNS 0060).

## 5. Mutual identification (ADR) and registration certificates (ETSI TS 119 475)

Requests can carry `verifier_info` (OpenID4VP 1.0):

| Format | What the answering wallet checks |
|---|---|
| `registration_cert` | `rc-wrp+jwt` from a trusted registrar, bound to this `client_id`, not expired or revoked (`registry_uri`). Requested credentials and details are compared with the registration: anything more is flagged as **over-asking**. |
| `btn_identity` / `ebwoid` | The requester's own IEC DIA or EBWOID, presented with a key-binding JWT (`nonce`, `aud` = this request), and bound to the requester's DID. |
| `ebw_wallet_unit` | Business wallet unit attestation (BWUA = instance + server key attestation), `typ key-attestation+jwt`, plus a key-binding JWT for this request. |

Wallet-to-wallet requests include all three automatically. The platform admin is the registrar (`/api/admin/registrar`). Code: `src/services/identification.js`, `src/services/walletProvider.js`.

## 6. Trust infrastructure

- **List of Trusted Entities** (ETSI TS 119 602, JSON binding, shaped like WE BUILD's `wrprc-providers-lote.json`): `GET /trust/lote.json`, signed `GET /trust/lote.jwt`, and `GET /trust/lote.jws` (General JWS with an ML-DSA signature). Each issuer lists its authorised attestation types and vct.
- **AuthZEN trust evaluation** (draft-johansson-authzen-trust, ADR *eaa-key-binding-authzen*): `POST /trust/evaluation` answers "is this key bound to this name for this role?" Subject can be a DID or a public directory identifier. Decisions are signed by the trust anchor. Metadata: `/.well-known/authzen-configuration`.

## 7. Documents vs attestations, and registered delivery (QTSP group)

Following WE BUILD's decision to keep documents and attestations apart: a document (invoice PDF/XML) travels as a document, and an attestation vouches for it by hash.

`src/services/delivery.js` sends documents wallet to wallet with evidence shaped like **ETSI EN 319 522-3** (fields from WE BUILD's `erds-evidence.json`): SubmissionAcceptance → ContentConsignment → AcceptanceByRecipient / RejectionByRecipient. Each evidence is a compact JWS by the party's DID key plus an ML-DSA companion. Anyone can check one at `POST /erds/evidence/verify`.

This is evidence between the parties, **not a qualified (QERDS) service**. Event URIs are in the BTN namespace until the ETSI URIs are confirmed.

## 8. Smaller items

- **Pairwise sign-in**: SIOPv2 with a JWK-thumbprint subject that is different for every site ("Sign in privately").
- **Self-issued attestations**: a business may attest some things itself (site, payment terms, company info). Verifiers see "self-issued, not qualified".
- **Business wallet unit attestation**: `GET /api/wallets/:id/wallet-unit-attestation`.
- **Interop test bed**: the WE BUILD test cases VCI-001…008 and VP-001…007 are mapped in the Interop Lab, with a self-check at `GET /interop/webuild`.

## 9. Findings worth sending back to WE BUILD

1. In W3C VCs, `id` in the subject is the holder's identifier. EBWOID uses `id` for the EUID. That is fine in SD-JWT VC but clashes in W3C formats. We store it as `euid`.
2. The eInvoice canonicalisation method is still open in the rulebook. We accept exact bytes, and RFC 8785 for JSON payloads, and say which one matched.
3. Non-EU parties have no EUID, yet `identifier.euid` is required. We suggest an EUID-shaped identifier for Indian exporters, for example `INDGFT.<IEC>`, until a cross-border rule exists.
4. For cross-border trade (India–EU), BTN's IEC DIA and GSTIN map onto EBWOID and VAT ID. A joint pilot could test one invoice with an IRP-registered e-invoice on one side and a WE BUILD eInvoice attestation on the other.

## Not taken, and why

- Qualified services (QEAA, QERDS), EU trusted lists and EUID registers: these are legal and governance roles, not code.
- PID-based natural-person flows: BTN holds business credentials.
- WE BUILD's GitHub policies: BTN keeps its own contribution rules.

Licence: WE BUILD material is Apache-2.0. See `vendor/webuild/LICENCE` and `NOTICE`.
