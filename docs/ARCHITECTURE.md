# Architecture

See also: [STANDARDS.md](STANDARDS.md) (open standards and conformance), [CONSENT-AND-SHARING.md](CONSENT-AND-SHARING.md), [FLOWS.md](FLOWS.md), [DEVELOPER-GUIDE.md](DEVELOPER-GUIDE.md).

## The four layers (from the concept note) and where they live

| Layer | In this build |
|---|---|
| **3. Applications** built by others | `src/services/verifier.js` plays one (the financing interface). Any application can be built the same way using the open endpoints in `docs/API.md`. |
| **2. APIs, SDKs, open standards** | `src/routes/protocol.js` (public: DIDs, OpenID4VCI, OpenID4VP, status lists) and `src/routes/wallet.js` (the wallet's own REST API). |
| **1. BTN Open Wallet services** | `src/services/*` and `src/lib/*`, listed below. |
| **0. Trust and issuance** | Outside the wallet. `src/services/issuer.js` is a test stand-in only. `src/services/trust.js` is the wallet's view of who is trusted. |

## The 12 wallet services

| # | Service (concept note) | Where |
|---|---|---|
| 1 | Wallet management | `services/accounts.js` (wallets, members, roles owner/signer/viewer) |
| 2 | DID and sub-DID management | `lib/did.js`, `lib/keystore.js`, `services/accounts.js`. Wallet DID `…:wallets:<id>`, each person `…:wallets:<id>:users:<uid>` |
| 3 | VC storage, versions and linking | `services/vault.js` `storeCredential`, `getCredential` |
| 4 | Credential issuance and receipt | `services/vault.js` `receiveFromOffer` (OpenID4VCI pre-authorised flow), `importCredential` |
| 5 | Credential verification | `services/verify.js` (one pipeline used by wallet and verifier) |
| 6 | Status checking | `services/verify.js` `checkStatus`, `services/vault.js` `refreshStatus` and the periodic `refreshAll` |
| 7 | Digital signing and signing authority | `services/presentations.js` `approvePresentation`: key-binding signatures; DSA only usable by its named holder |
| 8 | Trust registry integration | `services/trust.js` (local registry, or `TRUST_REGISTRY_URL`) |
| 9 | Consent management | `services/presentations.js` consents table; withdraw; optional update notices |
| 9a | Consent types, receipts, standing permission, proofs | `services/consent.js`, `services/proofs.js`, inbox in `services/presentations.js` |
| 9c | BTN Event / Consent registry integration | `services/btnEvents.js` (outbox), `services/btnRegistry.js` (reference registry) |
| 9b | Wallet-to-wallet exchange | `services/exchange.js`: signed peer requests, strict verification of answers, move-by-re-issue (see WALLET-TO-WALLET.md) |
| 10 | Permission sharing and selective disclosure | `lib/sdjwt.js` (SD-JWT disclosures), UI "Share with a bank" |
| 11 | Audit trail and access logs | `services/audit.js` hash-chained log |
| 12 | Security and key protection | `lib/crypto.js` AES-256-GCM at rest, scrypt passwords, `middleware.js`, `lib/safefetch.js` SSRF guard |

## Credentials

Format: W3C VC Data Model 2.0 payload, secured as **SD-JWT** (`typ: vc+sd-jwt`), signature **EdDSA (Ed25519)**.
Claims the issuer marks as selectively disclosable are replaced by salted hashes; the holder reveals only the ones needed. Identifiers (IEC, invoice number, DIDs) stay visible. Each credential carries `cnf` (the holder's key), so only the holder can present it (key-binding JWT bound to verifier and nonce).

Status is carried three ways inside `credentialStatus`:
- **Bitstring Status List** `revocation` and `suspension` (W3C), signed by the issuer, served at `/issuers/<slug>/status/<purpose>`.
- **CredentialRegistryEntry** (our extension): the issuer's record for this credential: `active | revoked | suspended | superseded`, `supersededBy`, and for invoices the list of credit and debit notes raised against it. This is how a bank sees notes the exporter did not share.

### Updates, versions, credit and debit notes (design decisions)

- A credential is **immutable**. A correction is a **new credential** from the same issuer with `version = n+1` and `supersedes = <jti>`. The wallet keeps both, marks the old one `superseded`, and refuses to present it.
- A **credit or debit note is its own credential** pointing at the invoice (`refersToInvoice.invoiceNumber`). The invoice is never changed. The wallet links them by common references and shows a **derived net value**, labelled derived; the issuer stays the source of truth.
- **Status changes** (cancel, revoke, suspend, expiry) are detected by re-checking (every `STATUS_REFRESH_MINUTES`, on demand, and just before every share) and raised as alerts.
- **Banks are told** about later changes only if the exporter ticked "tell this bank about updates" when consenting. The notice is a JWT signed by the wallet DID and carries no credential content.

### Linking

Credentials are linked by three references extracted per type (`refs` in the type definition): `iec`, `invoiceNumber`, `shippingBillNumber`. Stored in `credential_refs` (indexed). Linking is within one wallet, i.e. one entity.

### Registering a new credential type

Admin → **Credential types** → *Register*: JSON Schema for the details, which claims may be hidden (`sd_claims`), which details link it (`refs`), who holds it (`entity` or `signer`), whether it is versioned. No code change.

## Consent versus authority

Two separate checks, as in the concept note:

1. **Consent**: the person using the wallet approves what is shared with whom, for what purpose. Stored in `consents`.
2. **Authority**: the DSA. The wallet will only attach a DSA to a presentation if it is held by the same person who is approving (sub-DID match). The verifier then checks the DSA scope, its limit, that the signer's DID is a sub-DID of the same wallet that holds the IEC DIA and the invoice, and that the IEC matches on every credential (`verifier.js` `crossChecks`).

## Security measures in the code

- Private keys and credentials encrypted at rest (AES-256-GCM, key derived from `MASTER_KEY`). Passwords: scrypt. Sessions: HttpOnly, SameSite cookies; writes require a custom header (CSRF).
- Login throttling and account lock; rate limits; Helmet with a strict content security policy (no inline scripts).
- All outbound calls through `lib/safefetch.js`: https only, private and internal addresses refused (DNS rebinding safe), size and time limits.
- Offers are single-use and expire in 24 hours; access tokens expire in 10 minutes; issuance needs proof of possession of the holder key.
- Presentation replay is blocked by per-request nonce, audience and one-answer-per-request; tampering with a disclosure, payload or key-binding is detected (see `test/crypto.test.js`).
- Audit log is hash-chained; `/api/admin/audit/verify` detects any edit.

## Known gaps

See README "Honest limits". Main ones: simplified OpenID4VCI/VP profile, DB-held keys (use KMS/HSM), no MFA/SSO/email, single instance.
