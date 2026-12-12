# Flows

All diagrams are Mermaid (they render on GitHub). Names: **Issuer** (DGFT, GSTN e-Invoice, Customs, a bank), **Wallet** (BTN Open Wallet), **Verifier** (the financing application / bank).

## 1. Set-up: who is who

```mermaid
flowchart LR
  subgraph Wallet service
    W[Wallet DID<br/>did:web:HOST:wallets:ID] --> U1[Owner sub-DID<br/>…:users:UID]
    W --> U2[Signer sub-DID<br/>…:users:UID2]
  end
  I[Issuer DID<br/>did:web:HOST:issuers:slug] -. trusted for type .-> T[(Trust registry)]
  V[Verifier DID<br/>did:web:HOST:verifiers:slug]
```
Each DID resolves over HTTPS to a DID document holding its public key. The wallet's trust registry says which issuer DIDs may issue which credential types.

## 2. Receiving a credential (OpenID4VCI, pre-authorised code)

```mermaid
sequenceDiagram
  participant I as Issuer
  participant P as Person
  participant W as Wallet
  I->>I: Create offer (type, claims) + one-time code
  I-->>P: Link / QR: openid-credential-offer://?credential_offer_uri=…
  P->>W: Open link, choose holder (entity, or a named signer for a DSA)
  W->>I: GET offer, GET /.well-known/openid-credential-issuer
  W->>I: POST token (grant_type pre-authorized_code)
  I-->>W: access_token, c_nonce
  W->>W: Sign proof JWT with holder key (aud=issuer, nonce=c_nonce)
  W->>I: POST credential (Bearer, proofs.jwt)
  I->>I: Verify proof, resolve holder DID, sign SD-JWT bound to holder key, mark offer used
  I-->>W: credentials[0].credential
  W->>W: Full verification pipeline, trust check, schema, status
  W->>W: Link by IEC / invoice / shipping bill, supersede older version, store encrypted, audit
```

## 3. Updates: versions, credit notes, debit notes

```mermaid
flowchart TD
  A[Invoice v1] -->|issuer corrects| B[Invoice v2<br/>supersedes v1]
  A -. wallet marks .-> A2[v1 = superseded<br/>cannot be shared]
  A -->|issuer raises| C[Credit note CN-1<br/>refersToInvoice]
  A -->|issuer raises| D[Debit note DN-1<br/>refersToInvoice]
  C & D --> N[Wallet shows net value<br/>DERIVED, invoice unchanged]
```
The credit/debit note is its own credential. The invoice is never edited. Only the issuer can supersede, revoke or suspend.

## 4. Status changes

```mermaid
sequenceDiagram
  participant I as Issuer
  participant W as Wallet
  participant V as Verifier (if allowed)
  I->>I: Revoke / suspend (flip bit in signed status list) or supersede (registry entry)
  loop every STATUS_REFRESH_MINUTES, on open, and before every share
    W->>I: GET status list(s) and registry entry
  end
  W->>W: Update status, alert the owner, block sharing
  opt consent allowed updates
    W->>V: POST signed notice
  end
```

## 5. Sharing with a bank (consent-based presentation)

See the full diagram and rules in [CONSENT-AND-SHARING.md](CONSENT-AND-SHARING.md#2-the-step-by-step).

## 6. Wallet to wallet

Asking another wallet (VP) and moving a credential (re-issue), with diagrams and rules: [WALLET-TO-WALLET.md](WALLET-TO-WALLET.md).

```mermaid
flowchart LR
  A[Wallet A asks] -->|signed OpenID4VP request| B[Wallet B]
  B -->|person consents, shares minimum| A
  H[Holder wallet] -->|signed move request| I[Issuer]
  I -->|one-time offer| N[New wallet]
  N -->|collects, old copy revoked| I
```

## 7. Consent, proofs and BTN events

Consent types, standing permission through the wallet inbox, and proofs the holder creates: [CONSENT-AND-SHARING.md §7](CONSENT-AND-SHARING.md#7-the-consent-model-btn-cdm10). Signed events and the registry (financing lock): [BTN-EVENTS.md](BTN-EVENTS.md).

```mermaid
sequenceDiagram
  autonumber
  participant I as Issuer (GSTN)
  participant W as Exporter wallet
  participant B1 as Bank 1
  participant B2 as Bank 2
  participant R as BTN registry
  I->>R: INVOICE_ISSUED (doc key)
  W->>R: CREDENTIAL_RECEIVED
  B1->>W: signed request (purpose, consent asked)
  W->>B1: presentation + signed consent receipt
  W->>R: CONSENT_GRANTED, PRESENTATION_SHARED, SIGNED_UNDER_DSA
  B1->>R: FINANCING_REQUESTED → lock granted
  B2->>W: request for the same invoice
  W->>B2: presentation
  B2->>R: FINANCING_REQUESTED → refused: locked by Bank 1
  B1->>R: INVOICE_FINANCED … FINANCE_REPAID, FINANCING_CLOSED
```

## 8. The recourse financing journey end to end

```mermaid
flowchart LR
  A[DGFT issues IEC DIA] --> W[(Wallet)]
  B[DSA authority issues DSA to named signer] --> W
  C[Invoice source issues Invoice VC] --> W
  D[Customs issues Shipping Bill VC] --> W
  W -->|signer consents, shares minimum| V[Financing app / bank]
  V -->|checks: signatures, status, trust,<br/>same IEC, delegate, DSA scope + limit,<br/>shipping bill link + stage, notes,<br/>duplicate financing| R{Result}
  R -->|all pass| OK[Ready for credit review]
  R -->|any fail| NO[Not accepted + reasons]
```
The wallet stores and presents. The financing app judges. The bank decides to lend.
