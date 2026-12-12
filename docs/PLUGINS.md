# Using BTN Open Wallet as a plugin in web apps

> Three layers, use one or all: a **front-end plugin** for any web page, a **server API** for apps and AI agents
> connected to one wallet, and **open protocols** for everything else. Checked in **December 2026**.

```
            Your web app (bank portal, ERP, marketplace, AI assistant)
   ┌───────────────────────────┬───────────────────────────────┬──────────────────────────┐
   │ 1. Front-end plugin        │ 2. Connected-app API           │ 3. Open protocols          │
   │ /sdk/btn-wallet.js         │ /api/agent/* + webhooks        │ OpenID4VCI / OpenID4VP     │
   │ widget · web components    │ scoped token, one wallet       │ W3C VC API, DC API         │
   │ pop-up · DC API · QR       │ read + prepare, person approves│ any wallet, any verifier   │
   └───────────────────────────┴───────────────────────────────┴──────────────────────────┘
                       BTN Open Wallet (keys never leave it; every share needs the person)
```

## 1. Front-end plugin (any page, any framework)

```html
<script src="https://YOUR-WALLET/sdk/btn-wallet.js"></script>

<!-- ask for credentials: your server created the OpenID4VP request -->
<btn-wallet-request request="openid4vp://?client_id=…&request_uri=…" poll-url="/my/status/123"></btn-wallet-request>

<!-- hand out a credential: your server created the OpenID4VCI offer -->
<btn-wallet-offer offer="openid-credential-offer://?credential_offer_uri=…"></btn-wallet-offer>

<script>
  document.querySelector('btn-wallet-request').addEventListener('btn-result', (e) => console.log(e.detail));
</script>
```

The widget offers, in order: a browser or phone wallet through the **W3C Digital Credentials API**; a wallet **app on this device** (`openid4vp://`); **BTN Open Wallet in a pop-up** (it reports back with `postMessage`, checked against the wallet's origin, outcome only, no data); a **QR code** for any wallet on another device. JavaScript API: `BTNWallet.requestPresentation`, `offerCredential`, `openPopup`, `presentationLinks`, `offerLinks`, `verify`. Allow `img-src` from the wallet origin in your CSP.

## 2. Connected apps and AI agents (server API)

A wallet owner connects an app under **Apps and AI agents**, choosing:

| Setting | Meaning |
|---|---|
| Kind | Web app or AI agent (shown to people) |
| Scopes | `credentials:read`, `credentials:receive`, `presentations:prepare`, `events:read`, `verify` |
| Allowed origins | Browser origins allowed to call the API (CORS); calls from other origins are refused |
| Webhook | https address that receives the wallet's signed events |
| Calls per minute, valid for | Rate limit and expiry |

Connecting needs a step-up (passkey). The token (`btnapp_…`) is shown once and works for that wallet only.

| Endpoint (`Authorization: Bearer btnapp_…`) | Scope | What it does |
|---|---|---|
| `GET /api/agent/me` | — | App, wallet and the rules |
| `GET /api/agent/credentials` | `credentials:read` | Credential list with claims (never the signed files) |
| `POST /api/agent/requests/resolve` `{ request }` | `presentations:prepare` | Who is asking, for what, which credentials fit, **safety warnings** |
| `POST /api/agent/requests/prepare` `{ request, selections, consent }` | `presentations:prepare` | Creates an **approval**; nothing is sent |
| `GET /api/agent/approvals/{id}` | — | `pending` · `approved` · `rejected` · `expired` · `failed` |
| `POST /api/agent/offers/receive` `{ offer, txCode }` | `credentials:receive` | Collects a credential |
| `POST /api/agent/verify` `{ verifiableCredential }` | `verify` | Checks a credential |

**Rules an app or agent cannot break:** it never shares on its own (a person approves each answer, with step-up); it acts for one wallet only; text from verifiers comes back marked as untrusted, with warnings; every call is rate limited and audited; the owner can disconnect it at any moment.

### Webhooks
Each delivery is a JSON body signed by the wallet, so the receiver can trust it without a shared secret:

```json
{ "type": "CREDENTIAL_RECEIVED", "event": "<BTN event JWT, Ed25519>", "event_pq": { "protected": "…", "signature": "<ML-DSA-65>" } }
{ "type": "APPROVAL_DECIDED", "notice": "<btn-webhook+jwt>", "notice_pq": { … } }
```

Verify the JWT with the key in the wallet's DID document (`/wallets/{id}/did.json`, `#key-1`) and the companion with `#key-mldsa65` (see `src/lib/pq.js` → `verifyCompanion`). Headers: `btn-webhook-id`, `btn-webhook-event`. Failed deliveries are retried up to 8 times.

### Typical AI-agent loop
1. `resolve` the request a bank sent → read `safety.warnings` and the candidate credentials.
2. `prepare` with the least the bank needs → tell the person "please approve in your wallet".
3. Poll `approvals/{id}` or wait for the `APPROVAL_DECIDED` webhook.

## 3. Open protocols (no BTN-specific code at all)
Any OpenID4VCI 1.0 issuer and OpenID4VP 1.0 verifier works with the wallet; any standard wallet works with the BTN test kits; back offices can use the W3C VC API. See [INTEROPERABILITY.md](INTEROPERABILITY.md).

## Example
`examples/web-app/server.mjs` is a small bank website using the front-end plugin. Security model: [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md).
