# Consent-based sharing (Verifiable Presentations)

This is the heart of the wallet: **nothing leaves the wallet unless a person who is allowed to decide has seen who is asking, what for, and exactly which details, and has said yes.** This document explains the idea, then the exact steps, checks and data.

## 1. The principles

1. **Ask-then-share, never push.** A verifier (bank, platform) can only *ask*. The wallet shows the request to a person. There is no API that lets a verifier pull credentials.
2. **Know who is asking.** The request is a signed object. The wallet resolves the verifier's DID, checks the signature, and checks the reply address belongs to the same domain as the verifier's identity. A forged "bank" request fails.
3. **Share the least.** The request lists claims as *required* or *optional*. Only claims the holder is willing to reveal are revealed (SD-JWT selective disclosure). Everything else stays as salted hashes the verifier cannot read.
4. **Consent and authority are two different checks.**
   - *Consent* = "does the person in front of the screen agree to share this?"
   - *Authority* = "is that person allowed to act for the entity?" For trade finance this is the **DSA** (Document Signing Authorisation). A DSA is held by one named person and the wallet will only attach it to a presentation made by that same person.
5. **Fresh, not stale.** Just before sharing, the wallet re-checks status with the issuer. A revoked, suspended, expired or superseded credential cannot be shared.
6. **Bound to this exchange.** The presentation is signed for one verifier (`aud`) and one request (`nonce`). Sent anywhere else, or again, it fails.
7. **A record the exporter keeps.** Every share creates a consent record (who, why, what, when, until when). The exporter can see it and withdraw it.
8. **Updates only if allowed.** The bank is told about later changes (amendment, revocation, cancellation) *only* if the exporter ticked that box.

## 2. The step by step

```mermaid
sequenceDiagram
  autonumber
  participant V as Verifier (bank / financing app)
  participant W as Wallet (BTN Open Wallet)
  participant P as Person (owner or signer)
  participant I as Issuers (status lists)

  V->>V: Create signed request: who I am, purpose, claims wanted, nonce, response address
  V-->>P: Link or QR  (…/#/present?request_uri=…)
  P->>W: Open link
  W->>V: GET request object (JWT)
  W->>W: Verify signature via verifier's did:web, check response host = verifier host, check expiry
  W->>I: Re-check status of matching credentials
  W-->>P: Show: who is asking, purpose, what each credential would reveal, what stays hidden
  P->>W: Choose credentials, optional claims, "tell the bank about updates?" and Share
  W->>W: Authority check (DSA only for its named holder), build SD-JWT presentations + key-binding (aud, nonce)
  W->>W: Record consent (what, to whom, until when)
  W->>V: POST response_uri  vp_token {queryId: [presentation]}, state
  V->>V: Verify signature, disclosures, binding, validity, schema, trust, status, then cross-checks
  V-->>W: Result (accepted or not)
  Note over W,V: Later, if allowed: signed notice from wallet to verifier on revoke/amend/withdraw
```

## 3. What a request looks like

The verifier signs a JWT (`typ: oauth-authz-req+jwt`, `kid: <verifier DID>#key-1`):

```json
{
  "client_id": "did:web:bank.example:verifiers:demo-bank",
  "client_name": "Demo Bank",
  "response_mode": "direct_post",
  "response_uri": "https://bank.example/verifier/response/REQ123",
  "nonce": "…one-time…", "state": "…",
  "purpose": "Recourse invoice financing",
  "exp": 1790000000,
  "retention_days": 90,
  "notify_url": "https://bank.example/verifier/notify/REQ123",
  "dcql_query": { "credentials": [
    { "id": "iec", "type": "IECDIACredential", "claims": [ {"name":"iec"}, {"name":"status"} ] },
    { "id": "invoice", "type": "InvoiceCredential",
      "claims": [ {"name":"invoiceNumber"}, {"name":"invoiceValue"}, {"name":"dueDate","required":false} ] }
  ]}
}
```

Rules the wallet enforces on every request (`src/services/presentations.js` → `fetchRequestObject`):

| Check | Why |
|---|---|
| `kid` starts with `client_id#` | The key must belong to the DID that claims to be asking |
| Signature verifies with the key found by resolving that DID | Proves the verifier controls its domain |
| `response_uri` host equals the DID's host | Answers cannot be redirected to a third party |
| `exp` in the future | Requests are short-lived (the test verifier uses 30 minutes) |
| `nonce`, `state`, `dcql_query` present | Needed for binding and matching |
| The fetch itself goes through the SSRF-guarded client | Requests cannot point the wallet at internal addresses |

## 4. What the person decides

For each requested credential the wallet lists the candidates it holds and says plainly which can be used and why not otherwise ("Status is revoked", "Not the current version", "Held by another signer", "Does not contain invoiceValue").

The person then:
- picks one credential per request item (the current version is the only usable version),
- sees **Always shared** (claims that are not hideable, such as identifiers) and **Shared because required** and **Optional** (tick to include),
- sees everything that stays **Hidden**,
- decides whether the bank may be **told about later updates** (shown only if the request offered a notify address),
- shares or declines. Declining is recorded too.

Roles: `owner` and `signer` can share; `viewer` cannot. A **DSA** is only offered to, and accepted from, the person it was issued to.

## 5. What the wallet sends

```
POST {response_uri}
content-type: application/x-www-form-urlencoded

state=…&vp_token={"iec":["<sd-jwt>~<disclosures>~<kb-jwt>"],"invoice":["…"]}&wallet_did=did:web:…&consent_id=…
```
(The verifier test kit also accepts the same fields as JSON.)

Each presentation is an **SD-JWT+KB** (RFC 9901): the issuer's signed credential, only the disclosures the person chose, and a key-binding JWT signed by the wallet's key containing `aud` (verifier DID), `nonce` (from the request), `iat` and `sd_hash` (hash of everything before it). So a copied presentation is useless to anyone else.

## 6. What the verifier does

`src/services/verify.js` is the single verification pipeline (the wallet uses the same code on receipt):

1. **Signing key belongs to the stated issuer** (DID resolution).
2. **Issuer signature** valid (EdDSA).
3. **Disclosures** match the signed digests (a forged value fails).
4. **Holder binding**: KB-JWT valid for this `aud` and `nonce`, signed by the `cnf` key.
5. **Validity window** (`validFrom`, `validUntil`).
6. **Schema**: the claims fit the registered type.
7. **Trust**: is this issuer allowed to issue this type? (trust registry)
8. **Status**: revocation and suspension bits, and the registry entry (superseded, notes raised).

Then **cross-checks** across the credentials (the financing test verifier shows a good set to copy): same IEC everywhere; IEC active; invoice and IEC held by the same wallet; the DSA holder's DID is a sub-DID of that wallet; DSA scope covers financing; invoice within the DSA's signing limit; shipping bill refers to this invoice and is at the right stage; credit/debit notes on record; invoice not already financed.

The decision to lend stays with the bank. The test verifier only reports `ready_for_credit_review` or `not_accepted` with the reasons.

## 7. The consent model (BTN-CDM/1.0)

Every share creates a **consent**: the holder's permission for **one** verifier, for **one** purpose, over named credentials and named details, for a stated time, with stated limits. Code: `src/services/consent.js`.

### 7.1 Types of consent

| Type | What the verifier may do | Period | Uses |
|---|---|---|---|
| **Just this once** (`one_time`) | Use what was shared once, for the stated purpose. Cannot ask again under this consent. | Until the retention period ends | 1 |
| **For a set period** (`time_bound`) | Rely on what was shared until the end date (e.g. during a loan assessment). Told of changes if updates are on. | Today until the chosen date (max 1 year) | Not repeatable |
| **Standing permission** (`standing`) | Ask **again** for the same details and purpose; the wallet answers **automatically** and tells the holder each time. | Optional start date to end date (max 1 year) | Up to N automatic answers (1–100) |

The verifier says what it would like in its signed request (`consent_request`: `type`, `period_days`, `max_uses`, `retention_days`) and a `purpose_code`. The holder sees this and may give **less, never more**.

### 7.2 What the holder sets (every consent)

| Term | Field | Default |
|---|---|---|
| Purpose code | `purpose_code` | from the request: `INVOICE_FINANCING`, `CREDIT_ASSESSMENT`, `KYC_ONBOARDING`, `TRADE_DUE_DILIGENCE`, `EXPORT_INCENTIVE`, `REGULATORY_COMPLIANCE`, `AUDIT`, `INSURANCE`, `LOGISTICS`, `OTHER` |
| Which credentials and **which details** | `disclosed`, receipt `data` | only required details + details the holder ticks |
| Valid from / until | `valid_from`, `expires_at` | see 7.1 |
| Max automatic answers | `max_uses`, `use_count` | standing only |
| Delete data after (days) | `retention_days` | from request, else 90 |
| May pass on to third parties | `third_party` | **No** |
| May go outside India | `cross_border` | **No** |
| Tell the verifier of changes | `allow_updates` | on if offered |
| Legal basis | `legal_basis` | `consent` |

### 7.3 The signed consent receipt

Each consent produces a JWT, `typ: btn-consent+jwt`, signed with the **key of the person who consented** (their sub-DID), sent to the verifier with the presentation (`consent_receipt`), and kept by the wallet. The verifier checks it is signed by a person of the presenting wallet and addressed to itself. Aligned with ISO/IEC TS 27560 (consent records), the Kantara Consent Receipt and the DEPA consent artefact.

```json
{
  "iss": "did:web:wallet.example:wallets:W:users:U",   "sub": "did:web:wallet.example:wallets:W",
  "aud": "did:web:bank.example:verifiers:bank",        "jti": "<consent id>",
  "nbf": 1795770000, "exp": 1800900000,
  "consent": {
    "spec": "BTN-CDM/1.0", "type": "standing", "purpose": "Ongoing monitoring", "purposeCode": "INVOICE_FINANCING", "legalBasis": "consent",
    "controller": { "did": "did:web:bank.example:verifiers:bank", "name": "Demo Bank" },
    "principal":  { "did": "did:web:wallet.example:wallets:W", "name": "Demo Exports Pvt Ltd" },
    "grantedBy":  { "did": "did:web:…:users:U", "role": "signer", "designation": "Finance Manager" },
    "data":  [{ "type": "InvoiceCredential", "credential": "urn:uuid:…", "claims": ["invoiceNumber", "invoiceValue", "…"] }],
    "scope": { "credentials": [{ "type": "InvoiceCredential", "claims": ["…"] }] },
    "validFrom": "…", "validUntil": "…", "maxUses": 12, "retentionDays": 90,
    "thirdPartySharing": false, "crossBorderTransfer": false, "updateNotifications": true,
    "signedUnder": { "dsa": "urn:uuid:…", "delegate": "did:web:…:users:U" },
    "withdrawal": { "how": "In the holder's wallet …", "statusUri": "https://…/btn-registry/consents/<id>" },
    "channel": "request"
  }
}
```

### 7.4 Lifecycle and the BTN Consent Registry

```mermaid
stateDiagram-v2
  [*] --> active: CONSENT_GRANTED (receipt hash registered)
  active --> active: CONSENT_USED (standing, each automatic answer)
  active --> exhausted: CONSENT_EXHAUSTED (max uses reached)
  active --> revoked: CONSENT_REVOKED (holder withdrew)
  active --> expired: CONSENT_EXPIRED (period ended)
  [*] --> declined: CONSENT_DECLINED (nothing shared)
```

Every change is a signed BTN event (see [BTN-EVENTS.md](BTN-EVENTS.md)). The registry keeps the current status, so a verifier can ask **"is this consent still active?"** at `GET /btn-registry/consents/{id}` (answer includes a short-lived signed `statusToken`). Withdrawing a standing consent also stops automatic answers at once.

### 7.5 Standing permission: automatic answers through the wallet inbox

```mermaid
sequenceDiagram
  autonumber
  participant B as Bank
  participant W as Wallet
  participant R as BTN registry
  B->>W: resolve wallet DID, find service BTNWalletInbox
  B->>W: POST /wallets/{id}/inbox {request_uri}
  W->>B: GET signed request; verify bank signature
  W->>W: Find an active standing consent: same bank, same purpose code, every required detail in scope, uses left, inside the period
  alt covered
    W->>B: presentation (newest valid credentials) + the standing consent receipt
    W->>R: CONSENT_USED (and CONSENT_EXHAUSTED at the limit)
    W->>W: notify the holder: "answered automatically"
  else not covered
    W->>W: queue under "Requests to share"; notify the holder
  end
```

A signing authority (DSA) is only used automatically if the person who gave the standing permission is the person the DSA was issued to.

### 7.6 Proofs the holder creates (no request)

Under **Create a proof**, the holder picks credentials, ticks details, names a recipient DID (or "anyone with the link"), a purpose, "just this once" or "for a set period", an end date and an optional view limit. The wallet builds the SD-JWT presentations with a key-binding JWT whose `aud` is the recipient (or the proof's own URL) and a fresh `nonce`, signs a consent receipt (`channel: proof_link`) and returns a link with a secret. Anyone with the link can check it on the public page `#/proof/{id}?k=…`; machines use `GET /proofs/{id}?k=…` and `POST /verify/presentation`. Withdrawing the proof (or its consent) stops the link at once.

### 7.7 Storage

Table `consents` (`migrations/001_init.sql` + `003_btn.sql`): the fields above plus `receipt_jwt`, `receipt_hash`, `grantor_did`, `channel`, `parent_id` (each automatic answer is a child row of its standing consent), and `consent_uses`. Inbox requests: `inbox_requests`. Proofs: `proofs`.

**Honest limit:** a presentation that has been delivered cannot be un-sent. "Withdraw consent" records the withdrawal, updates the BTN Consent Registry and tells the verifier (if updates were allowed); the verifier must honour it under its agreement and the law (for example India's DPDP Act 2023, which needs its own legal review). It is not a technical recall.

## 8. Status after sharing: notices

If the exporter allowed updates, then whenever a shared credential later changes (revoked, suspended, superseded, withdrawn consent), the wallet sends the verifier a **signed notice**:

```
POST {notify_url}   { "notice": "<JWT typ el-notice+jwt, iss = wallet DID, aud = verifier, event, jti, type, status>" }
```

The notice carries no credential content, only the fact of change. The verifier checks the signature against the wallet DID and that this wallet is the one that presented. The bank can always check status itself, using the status list and registry entry inside the credential, notice or not.

## 9. Threats this design is meant to stop

| Threat | How it is handled | Test |
|---|---|---|
| Fake bank asks for data | Request signature + DID host check; person sees who is asking | e2e |
| Presentation replayed to the same or another verifier | `nonce`, `aud`, one answer per request, KB-JWT | `crypto.test.js`, e2e replay |
| Stolen credential file used by someone else | Credential bound to wallet key (`cnf`); KB-JWT must verify | `crypto.test.js` |
| Tampered claim | Disclosure digests under the issuer signature | `crypto.test.js` |
| Wrong person signs | DSA only attached for its holder; verifier re-checks delegate DID | e2e |
| Revoked or replaced credential shared | Status refreshed before every share; superseded versions blocked | e2e |
| Same invoice financed twice | Verifier-side duplicate guard (test verifier); real systems need a shared registry (open question in the concept note) | e2e |
| Verifier answer sent to attacker address | `response_uri` host must match the verifier DID host | e2e |
| Wallet used for server-side request forgery | All outbound calls through the SSRF-guarded client | e2e |

## 10. Building your own verifier

Minimum a verifier needs (see `DEVELOPER-GUIDE.md` for details):
1. A `did:web` identity with a published DID document and an Ed25519 key.
2. Serve a signed request object at a URL; hand the wallet link to the person.
3. Accept the `direct_post` response, verify each presentation (RFC 9901 + the checks in section 6), and answer with JSON.
4. Optionally accept signed notices.

`src/services/verifier.js` and `src/routes/protocol.js` are a complete, readable reference.
