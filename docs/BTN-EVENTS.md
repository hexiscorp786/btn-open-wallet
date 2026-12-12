# BTN events and the BTN registry

> Every important step in a credential's life, a consent's life and an invoice's financing becomes a **signed event** sent to the **BTN Event Registry**. Events carry **references and fingerprints only**, never the personal or commercial details. The registry signs a receipt for each one. Code: `src/services/btnEventTypes.js` (vocabulary), `src/services/btnEvents.js` (signing, outbox, delivery), `src/services/btnRegistry.js` (reference registry).

## 1. Why

- **One timeline per document.** The issuer, the exporter's wallet and each bank all post events about the same invoice. Anyone allowed to look sees one ordered history: issued → shared → financing requested → financed → closed.
- **No double financing.** A bank asks the registry for a **lock** on the invoice before financing. A second bank is told it is already locked or financed.
- **Consent you can check.** A bank asks the **Consent Registry** whether a consent is still active before relying on it again.
- **Evidence.** Each event is signed by whoever caused it and chained, so it cannot be denied or edited later.

## 2. The event (BTNTradeEvent/1.0)

A JWT, `typ: btn-event+jwt`, signed with the actor's DID key (`<actor DID>#key-1`):

```json
{
  "iss": "did:web:wallet.example:wallets:W", "jti": "urn:uuid:…", "iat": 1795770656,
  "btn": {
    "spec": "BTNTradeEvent/1.0", "type": "BTNTradeEvent", "id": "urn:uuid:…",
    "eventType": "PRESENTATION_SHARED", "category": "presentation", "occurredAt": "2026-11-27T09:10:00Z",
    "actor": "did:web:wallet.example:wallets:W",
    "subject": "did:web:wallet.example:wallets:W",
    "credential": "urn:uuid:<credential jti>",
    "document": { "key": "invoice:<sha256>", "type": "invoice" },
    "consent": "<consent id>",
    "data": { "credentialTypes": ["InvoiceCredential"], "claimCount": 7, "verifierStatus": 200, "channel": "request" },
    "prev": "<hash of this actor's previous event>"
  }
}
```

| Field | Meaning |
|---|---|
| `actor` | Who caused it and signed it (wallet, issuer or financier DID) |
| `subject` | The entity it is about (wallet DID: pseudonymous) |
| `credential` | Credential id (`jti`); anyone holding the credential can match it |
| `document.key` | Fingerprint of the business document: `sha256("btn:doc:v1|invoice|<IEC>|<invoice no>")`. Same key from issuer, wallet and bank |
| `consent` | Consent id (see [CONSENT-AND-SHARING.md](CONSENT-AND-SHARING.md#7-the-consent-model-btn-cdm10)) |
| `data` | Only the extra fields listed for that event type. Amounts are **bands** (`10K-100K`), never figures |
| `prev` | Hash chain per actor: `hash = sha256(prev + signed event)` |

**Never in an event:** names, addresses, GSTIN, invoice number, buyer, amounts, claim values.

## 3. Event vocabulary

**Credential lifecycle (in a wallet)**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `CREDENTIAL_RECEIVED` | wallet | A credential was collected from its issuer and stored in the wallet. | `credentialType`, `issuer`, `version`, `status` |
| `CREDENTIAL_VERSION_RECEIVED` | wallet | A newer version of a versioned credential (e.g. corrected invoice) was stored; the earlier one is now replaced. | `credentialType`, `issuer`, `version`, `supersedesRef` |
| `CREDENTIAL_IMPORTED` | wallet | A credential obtained outside an offer was imported (it must be bound to a key in this wallet). | `credentialType`, `issuer` |
| `CREDENTIAL_STATUS_CHANGED` | wallet | The wallet detected a status change (revoked, suspended, expired, replaced, valid again). | `credentialType`, `from`, `to` |
| `CREDENTIAL_REMOVED` | wallet | The holder removed the credential from the wallet. The issuer keeps its own record. | `credentialType` |
| `CREDENTIAL_MOVE_REQUESTED` | wallet | The holder asked the issuer to re-issue the credential to another wallet. | `credentialType`, `newHolderNamed` |

**Issuance and status (by the issuer)**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `CREDENTIAL_ISSUED` | issuer | Issuer issued a credential of a type without a more specific event. | `credentialType`, `version` |
| `CREDENTIAL_REVOKED` | issuer | Issuer revoked a credential (status list bit set). | `credentialType`, `reason` |
| `CREDENTIAL_SUSPENDED` | issuer | Issuer suspended a credential. | `credentialType` |
| `CREDENTIAL_REINSTATED` | issuer | Issuer lifted a suspension. | `credentialType` |
| `CREDENTIAL_SUPERSEDED` | issuer | Issuer replaced a credential with a newer version. | `credentialType`, `supersededByRef` |
| `CREDENTIAL_REISSUED` | issuer | Issuer re-issued a credential to another wallet; the old one is revoked ("moved"). | `credentialType`, `previousRef` |

**Trade document events (invoice, shipping bill, notes, payment)**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `IEC_DIA_ISSUED` | issuer | DGFT issued the IEC Digital Identity Attestation to the exporter wallet. | `iecStatus` |
| `INVOICE_ISSUED` | issuer | Invoice VC issued (version 1). | `version`, `currency`, `valueBand` |
| `INVOICE_AMENDED` | issuer | A corrected invoice was issued as a new version; the earlier version is superseded. | `version`, `supersedesRef`, `currency`, `valueBand` |
| `CREDIT_NOTE_ISSUED` | issuer | Credit note issued against an invoice (reduces the derived net value). | `currency`, `valueBand` |
| `DEBIT_NOTE_ISSUED` | issuer | Debit note issued against an invoice (increases the derived net value). | `currency`, `valueBand` |
| `SHIPPING_BILL_ISSUED` | issuer | Customs issued a Shipping Bill VC; stage tells how far export has progressed. | `stage`, `version`, `invoiceCount` |
| `PAYMENT_RECEIVED` | issuer | Inward remittance (IRM) credential issued by the bank; points at the invoice(s) it pays. | `currency`, `valueBand` |

**Signing authority (DSA)**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `DSA_GRANTED` | issuer | A Document Signing Authorisation was issued to a named signer of the entity. | `scope`, `hasLimit` |
| `SIGNED_UNDER_DSA` | wallet | A presentation was signed by a delegate under a DSA (who signed, under which DSA). | `dsaRef`, `delegateDid` |

**Consent (Consent Registry)**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `CONSENT_GRANTED` | wallet | The holder gave consent. Carries the hash of the signed consent receipt and its terms. | `verifier`, `consentType`, `purposeCode`, `validFrom`, `validUntil`, `maxUses`, `retentionDays`, `thirdParty`, `crossBorder`, `updates`, `receiptHash`, `credentialTypes`, `channel` |
| `CONSENT_DECLINED` | wallet | The holder declined a request. Nothing was shared. | `purposeCode` |
| `CONSENT_USED` | wallet | A standing consent was relied on to answer a request automatically. | `useCount`, `maxUses` |
| `CONSENT_REVOKED` | wallet | The holder withdrew consent. The verifier must stop relying on it. | `consentType` |
| `CONSENT_EXPIRED` | wallet | The consent period ended. | `consentType` |
| `CONSENT_EXHAUSTED` | wallet | A standing consent reached its maximum number of uses. | `maxUses` |

**Sharing and verification**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `PRESENTATION_SHARED` | wallet | The wallet sent a presentation (VP) to a verifier under a consent. | `credentialTypes`, `claimCount`, `verifierStatus`, `channel` |
| `PROOF_CREATED` | wallet | The holder created a proof link (a presentation made by the holder, not requested). | `credentialTypes`, `claimCount`, `audienceKind`, `expiresAt` |
| `PROOF_OPENED` | wallet | A proof link was opened. | `views` |
| `PROOF_REVOKED` | wallet | The holder withdrew a proof link. | — |
| `UPDATE_NOTICE_SENT` | wallet | The wallet told a verifier about a later change, because the consent allowed updates. | `event`, `to` |
| `PRESENTATION_VERIFIED` | verifier | A verifier received and verified a presentation (all checks passed). | `credentialTypes`, `consentType` |
| `PRESENTATION_REJECTED` | verifier | A verifier received a presentation that failed its checks. | `credentialTypes`, `failedChecks` |

**Wallet to wallet**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `PEER_REQUEST_CREATED` | wallet | A wallet asked another wallet for credentials. | `credentialTypes` |
| `PEER_PRESENTATION_RECEIVED` | wallet | A wallet received and verified another wallet's answer. | `accepted`, `credentialTypes` |

**Trade finance (duplicate-financing guard)**

| Event | Emitted by | Meaning | Extra data |
|---|---|---|---|
| `FINANCING_REQUESTED` | verifier | A financier puts a lock on an invoice while it is assessed. A second financier is told it is locked. | `product` |
| `FINANCING_DUPLICATE_BLOCKED` | verifier | A financier found the invoice already locked or financed elsewhere and stopped. | — |
| `INVOICE_FINANCED` | verifier | Financing sanctioned against the invoice. | `product` |
| `FINANCING_DECLINED` | verifier | Financier declined; the lock is released. | — |
| `FINANCE_DISBURSED` | verifier | Funds disbursed against the invoice. | — |
| `FINANCE_REPAID` | verifier | Financing repaid. | — |
| `FINANCING_CLOSED` | verifier | Financing closed; the invoice is released. | — |

## 4. Delivery (outbox)

```mermaid
sequenceDiagram
  autonumber
  participant A as Actor (wallet / issuer / bank)
  participant O as Outbox (btn_events)
  participant R as BTN Event Registry
  A->>O: emit(): build, sign, chain, store (never blocks the action)
  O->>R: POST /events {event}
  R->>R: verify signature (did:web), role may emit this type, idempotent on id
  R->>R: append to registry chain, update consent / document state
  R-->>O: 201 {receipt (btn-receipt+jwt), outcome}
  O->>O: mark delivered, keep receipt
  Note over O,R: on failure: retried every minute, up to 10 times; nothing is lost
```

The financing lock is sent **immediately** and the answer is used in the decision.

Settings: `BTN_EVENTS` (on/off, default on), `BTN_REGISTRY_URL` (default: the built-in registry on the same server, `<PUBLIC_URL>/btn-registry`), `ENABLE_BTN_REGISTRY` (run the built-in reference registry, default on).

## 5. The registry

### 5.1 Endpoints (public; pointers and hashes only)

| Endpoint | Purpose |
|---|---|
| `GET /btn-registry/did.json` | Registry DID (signs receipts and status answers) |
| `GET /btn-registry/event-types` | The vocabulary above, as JSON |
| `POST /btn-registry/events` `{event}` | Submit a signed event → `{receipt, outcome}` |
| `GET /btn-registry/events?doc=&credential=&consent=&actor=&subject=&type=&after=&limit=` | Query |
| `GET /btn-registry/events/{id}` | One event, with its signed form |
| `GET /btn-registry/consents/{id}` | Consent Registry: status, terms, uses, signed `statusToken` |
| `GET /btn-registry/documents/{docKey}` | Document state: financing state, who holds the lock, full timeline |
| `GET /btn-registry/chain` | Re-check the whole registry chain |

### 5.2 Rules it applies

- **Signature** must verify against the actor's DID, and the event must be signed by its own `actor`.
- **Role**: the actor's role must be allowed to emit that type (see "Emitted by"). A wallet cannot say an invoice is financed; an issuer cannot record consent.
- **Source tag** (BTN Authoritative / Verified / Asserted): issuer in the trust registry → **Authoritative**; known financier → **Verified**; wallet or unknown → **Asserted**.
- **Idempotent**: the same event id twice returns the same receipt.
- **Consent state**: only the wallet that granted a consent can change it.
- **Financing lock**:

```mermaid
stateDiagram-v2
  [*] --> none
  none --> locked: FINANCING_REQUESTED (lock granted)
  closed --> locked: FINANCING_REQUESTED
  locked --> financed: INVOICE_FINANCED / FINANCE_DISBURSED
  locked --> none: FINANCING_DECLINED
  financed --> closed: FINANCING_CLOSED (after FINANCE_REPAID)
  locked --> locked: FINANCING_REQUESTED by another financier → refused
  financed --> financed: FINANCING_REQUESTED by another financier → refused
```

Only the financier holding the lock can move it on.

### 5.3 The receipt

`typ: btn-receipt+jwt`, signed by the registry DID: `event_id`, `event_type`, `seq` (position in the registry), `hash` (registry chain), `received_at`, `source_tag`, `outcome` (e.g. `{"lock": {"granted": false, "state": "financed", "heldBy": "did:…"}}`).

## 6. Where events come from

| Step | Event(s) | Signed by |
|---|---|---|
| Issuer issues an invoice / note / shipping bill / IEC DIA / DSA / IRM | `INVOICE_ISSUED`, `INVOICE_AMENDED`, `CREDIT_NOTE_ISSUED`, `DEBIT_NOTE_ISSUED`, `SHIPPING_BILL_ISSUED`, `IEC_DIA_ISSUED`, `DSA_GRANTED`, `PAYMENT_RECEIVED` (+ `CREDENTIAL_SUPERSEDED`, `CREDENTIAL_REISSUED`) | Issuer |
| Issuer revokes, suspends, reinstates | `CREDENTIAL_REVOKED`, `CREDENTIAL_SUSPENDED`, `CREDENTIAL_REINSTATED` | Issuer |
| Wallet collects, imports, sees a status change, removes | `CREDENTIAL_RECEIVED`, `CREDENTIAL_VERSION_RECEIVED`, `CREDENTIAL_IMPORTED`, `CREDENTIAL_STATUS_CHANGED`, `CREDENTIAL_REMOVED` | Wallet |
| Holder consents, declines, withdraws; period ends; standing used | `CONSENT_GRANTED`, `CONSENT_DECLINED`, `CONSENT_REVOKED`, `CONSENT_EXPIRED`, `CONSENT_USED`, `CONSENT_EXHAUSTED` | Wallet |
| Wallet shares (and signs under a DSA) | `PRESENTATION_SHARED`, `SIGNED_UNDER_DSA` | Wallet |
| Holder creates, someone opens, holder withdraws a proof link | `PROOF_CREATED`, `PROOF_OPENED`, `PROOF_REVOKED` | Wallet |
| Wallet tells a bank about a change | `UPDATE_NOTICE_SENT` | Wallet |
| Wallet-to-wallet ask and answer, move | `PEER_REQUEST_CREATED`, `PEER_PRESENTATION_RECEIVED`, `CREDENTIAL_MOVE_REQUESTED` | Wallet |
| Bank verifies | `PRESENTATION_VERIFIED`, `PRESENTATION_REJECTED` | Bank |
| Bank finances | `FINANCING_REQUESTED`, `FINANCING_DUPLICATE_BLOCKED`, `INVOICE_FINANCED`, `FINANCE_DISBURSED`, `FINANCE_REPAID`, `FINANCING_CLOSED`, `FINANCING_DECLINED` | Bank |

## 7. For builders

- **A wallet** emits the wallet events above, signed with its own DID key. Use the same `document.key` recipe so its events join the issuer's and the bank's.
- **An issuer** emits the document events when it issues and changes status.
- **A financier** asks for the lock (`FINANCING_REQUESTED`) and reads `outcome.lock.granted` from the receipt before going ahead, then records each decision.
- **A registry operator** can replace the reference registry: keep the endpoints and receipt format, and add access control on queries, a keyed hash (HMAC with a registry pepper) for document keys, and the BTN Authority Registry for roles.

## 8. Honest limits

- The built-in registry is a **reference implementation** on one server, not the national BTN registry. Its queries are public because it holds only fingerprints; a production registry should still restrict who can query.
- Plain SHA-256 document keys can be guessed by someone who already knows an IEC and invoice number. Use a keyed hash in production.
- Roles are taken from the local trust registry and verifier list; production needs the BTN Authority Registry.
- Signatures are Ed25519 only (no hybrid post-quantum signature yet).
