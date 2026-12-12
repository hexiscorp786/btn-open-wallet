# Wallet-to-wallet exchange

> Can one wallet send VCs and VPs to another wallet? **Yes, in two ways, with the holder's consent each time.** A credential itself cannot be copied, because it is locked to one wallet's key. So we do two different things:
>
> 1. **Ask another wallet** (a presentation, VP). Your wallet asks someone else's wallet to share details with you. They consent, and only what they approve comes back.
> 2. **Move a credential** (re-issue). The issuer issues a fresh copy to the new wallet, and the old copy is revoked.

## What works, and what does not

| You want to… | Works? | How |
|---|---|---|
| Send **proof** (a VP) from my wallet to another wallet or app | Yes | The other side asks (OpenID4VP). I see who is asking and why, and choose what to share. |
| **Ask** another wallet for details about them | Yes | Menu: *Ask another wallet*. |
| **Copy** a VC file to another wallet and use it there | No | A VC is bound to the holder's key (that is what stops theft). A copy in another wallet cannot prove it belongs to that wallet. |
| **Move** a VC to another wallet | Yes, if the issuer supports it | *Move to another wallet* on the credential. The issuer re-issues; the old one is revoked. |
| Do this with an **EU wallet** | Not yet | See [EU-INTEROPERABILITY.md](EU-INTEROPERABILITY.md). Needs the HAIP profile (ES256, X.509, `direct_post.jwt`). |

## 1. Ask another wallet (VP request between wallets)

Here **your wallet acts as the verifier**. It signs the request with its own DID (`did:web:<host>:wallets:<id>#key-1`), so the other side can see it is really you.

```mermaid
sequenceDiagram
  autonumber
  participant A as Asking wallet (verifier role)
  participant B as Answering wallet (holder)
  A->>A: Create request: purpose, wanted credentials and details, retention
  A-->>B: Link, QR code or openid4vp:// deep link (outside the system)
  B->>A: GET request object (signed JWT, typ oauth-authz-req+jwt)
  B->>B: Verify A's signature against A's DID. Show who asks, why, what.
  B->>B: Person picks credentials and details, ticks consent
  B->>A: POST response (vp_token with SD-JWT presentations + key-binding, state)
  A->>A: Verify each presentation: issuer signature, trust registry, status, key binding (aud = A's DID, nonce), asked type, required details
  A->>A: Store result encrypted, notify, audit
  Note over A: Details are deleted automatically after the retention period, or when A deletes them
```

Rules the asking wallet enforces:

- **One answer only.** The first answer claims the request. A second answer, a replay, or a wrong `state` is refused.
- **Minimum disclosure.** Details that were not asked for stay hidden, even if the other wallet offers them.
- **Strict checks.** A revoked, expired, suspended or replaced credential fails. A credential made for another request (wrong nonce or audience) fails.
- **Limited time and storage.** The request expires (default 60 minutes). Received details are kept for the retention period (default 30 days) and then deleted. The asker can delete them sooner.
- **Roles.** Only owners and signers can ask. Viewers cannot.

### Endpoints

| Endpoint | Who |
|---|---|
| `POST /api/wallets/:wid/exchange/requests` `{purpose, query:{credentials:[{id,type,required?,claims:[{name,required?}]}]}, retentionDays?, expiresMinutes?}` | owner, signer |
| `GET /api/wallets/:wid/exchange/requests`, `GET …/:id` | owner, signer |
| `DELETE /api/wallets/:wid/exchange/requests/:id` (cancel, or delete received details) | owner, signer |
| `GET /wallets/:wid/exchange/requests/:rid/object` signed request object | public |
| `POST /wallets/:wid/exchange/response/:rid` the answer (form-encoded or JSON) | public (the other wallet) |

### Using it from another system

Any wallet or app that speaks OpenID4VP can answer: open the **request address** (`…/object`), verify the JWT with the key in the `kid` DID document, then POST `state` and `vp_token` to the `response_uri`. The `client_id` is the asking wallet's DID.

## 2. Move a credential to another wallet (re-issue)

```mermaid
sequenceDiagram
  autonumber
  participant H as Holder wallet (old)
  participant I as Issuer
  participant N as New wallet (any OpenID4VCI wallet)
  H->>I: GET /.well-known/openid-credential-issuer (finds reissue_endpoint)
  H->>I: POST reissue_endpoint { move_request: JWT signed with the credential-bound key }
  I->>I: Check holder, signature, audience, time, nonce, still active
  I-->>H: Offer (offer_uri, deep_link, expires_at)
  H-->>N: Offer link or QR (outside the system)
  N->>I: Normal OpenID4VCI: token, then credential with N's own proof
  I->>I: Issue to N's key. Revoke the old credential ("moved to another wallet")
  I-->>N: New credential
```

### The move request (`reissue_endpoint`)

The issuer publishes `reissue_endpoint` in its OpenID4VCI metadata. It must be on the issuer's own host. The holder sends:

```json
{ "move_request": "<JWT>" }
```

JWT header: `{ "alg": "EdDSA", "typ": "el-move-request+jwt", "kid": "<holder DID>#key-1" }`

JWT payload:

| Field | Meaning |
|---|---|
| `iss` | holder DID |
| `aud` | issuer base address (`credential_issuer`) |
| `jti` | the id of the credential to move |
| `new_holder` | optional `did:web`. If set, only that wallet can collect the new credential |
| `nonce` | random, single use |
| `iat`, `exp` | time, valid 5 minutes |

The issuer answers `200 { offer_uri, deep_link, expires_at, credential_type }`, or an error:

| `error` (code) | Meaning |
|---|---|
| `invalid_request` | Bad JWT, wrong type, bad signature, wrong audience, stale time |
| `unknown_credential` | This issuer did not issue that credential |
| `not_holder` | The signer is not the current holder |
| `not_movable` | Credential is revoked, expired, suspended or replaced |
| `replayed` | This move request (nonce) was already used |

### Safety rules (what makes this safe)

- Only the **current holder** can ask, proven by a signature with the credential's own key.
- The offer works **once** and expires (60 minutes). A newer move request cancels earlier uncollected ones.
- With `new_holder`, **only that wallet** can collect it. Without it, whoever holds the link can, so treat the link like cash.
- The old credential is **revoked only when the new one is collected**. It is never left valid in two places. If the old one is no longer active at that moment, collection is refused.
- Replays are blocked by the unique request nonce.
- The wallet never signs or issues anything. Only the issuer does.

### If you run a real issuer

Move is a small, optional addition to any OpenID4VCI issuer:

1. Add `reissue_endpoint` to your metadata.
2. Verify the move request as above (holder key from the credential's `cnf` or your records).
3. Create a normal pre-authorised offer for the same claims, optionally bound to `new_holder`.
4. Revoke the old credential when the new one is issued.

An issuer that does not publish `reissue_endpoint` is simply not movable. The wallet then says: *"This issuer does not offer moving credentials. Ask the issuer to issue it again to the new wallet."* That is always a valid fallback.

## Limits (honest)

- Both wallets must speak our profile: **did:web, Ed25519/EdDSA, W3C VC as SD-JWT, OpenID4VCI pre-authorised code, OpenID4VP `direct_post`**. Other wallets that speak the same profile can take part.
- A **certified EU wallet will not answer** or collect today. Its profile is different. See [EU-INTEROPERABILITY.md](EU-INTEROPERABILITY.md) for the work needed.
- *Move* depends on the issuer. *Ask* does not.
- Neither feature changes who is trusted. The trust registry still decides which issuers count.
- Not formally conformance-tested against other vendors. Test before relying on it.
