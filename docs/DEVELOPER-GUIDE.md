# Developer guide

How to understand the code, run it, and build your own issuer, verifier, wallet client or credential type on top of it.

## 1. Run it

```
git clone <this repo> && cd btn-open-wallet
npm install
npm start                  # http://localhost:3000  (built-in trial database, demo data on)
npm test                   # 24 tests
node examples/walkthrough.mjs   # no server: issue → present → verify in one file
```
Node 20 or newer. With no `DATABASE_URL` the app uses PGlite (embedded PostgreSQL, stored in `data/`). Set `DATABASE_URL=postgres://…` to use a real PostgreSQL. Demo logins are printed in the README (password is `DEMO_PASSWORD`, default `DemoPass#2026` in development).

## 2. Map of the code

```
src/
  server.js            Express app, security headers, rate limits, background status refresh
  config.js            Every setting, read from environment variables
  db.js                PostgreSQL / PGlite access and migrations
  middleware.js        Sessions, CSRF header, roles
  routes/
    protocol.js        PUBLIC standards endpoints (DID docs, OpenID4VCI, status lists, OpenID4VP, notices)
    wallet.js          The wallet's own REST API (needs sign-in)
    admin.js           Admin + issuer/verifier test-kit APIs
  services/            Business logic, one file per concern
    vault.js           Store, version, link, status, receive credentials
    verify.js          THE verification pipeline (signature → disclosures → binding → validity → schema → trust → status)
    presentations.js   Consent-based sharing (read request, authority check, build presentation, consent record)
    consent.js         Consent model: types, terms, signed receipts, standing permission, lifecycle
    proofs.js          Proofs the holder creates (VP links), public verification
    btnEventTypes.js   BTN event vocabulary
    btnEvents.js       Signed BTN events: outbox, hash chain, delivery to the registry
    btnRegistry.js     REFERENCE BTN registry: event log, Consent Registry, financing lock
    oauth.js           DPoP, PKCE, wallet attestation checks
    walletProvider.js  Wallet attestations for this wallet
    present.js         Builds a presentation for any stored format
    trustProtocols.js  TRQP v2.0, OpenID Federation 1.0, DID Configuration
    untp.js            UNTP identity anchor, traceability event, identity resolver
    exchange.js        Wallet-to-wallet: ask another wallet (wallet as verifier), move a credential (re-issue)
    credentialTypes.js Built-in types + registry (JSON Schema, selective-disclosure claims, link keys)
    accounts.js        Users, wallets, members, sub-DIDs
    trust.js           Which issuer may issue which type
    audit.js           Hash-chained audit log
    notify.js          Signed notices to banks
    issuer.js          TEST KIT: plays an issuer
    verifier.js        TEST KIT: plays a verifier (financing checks)
    demo.js            Demo data
  lib/                 Standards building blocks, no business logic
    sdjwt.js           SD-JWT issue / present / verify (RFC 9901), IETF SD-JWT VC, transaction data
    jose.js            Keys and JWS for EdDSA, ES256, ML-DSA-44; JWE ECDH-ES; JWK thumbprint; JCS
    formats.js         jwt_vc_json and ldp_vc (Data Integrity), VP builders, Token Status List, issuer key lookup (DID, x5c, JWT VC issuer metadata)
    dcql.js            DCQL and Presentation Exchange parsing, format alternatives
    x509.js            Test CA, leaf certificates, chain validation
    crypto.js          Ed25519, JWT, AES-GCM, password hashing
    did.js             did:web resolution and builders
    statuslist.js      W3C Bitstring Status List encoding
    keystore.js        Where private keys live (replace for HSM/KMS)
    safefetch.js       All outbound HTTP (SSRF-guarded)
migrations/            SQL schema
public/                The web app (vanilla JS modules, no build step)
test/                  End-to-end, crypto and network-safety tests
examples/              Runnable walkthrough and sample JSON
docs/                  This documentation
```

Rule of thumb: `lib/` = standards, `services/` = behaviour, `routes/` = HTTP only, `public/` = screens.

## 3. Build your own **issuer** (a real DGFT, GSTN, Customs or bank system)

You do **not** need this code. You need to publish a few things and follow the wire format in [API.md](API.md):

1. **A did:web identity**: `did:web:your.domain` (or with a path) → `https://your.domain/.well-known/did.json` containing an Ed25519 public key as `JsonWebKey` in `verificationMethod` and `assertionMethod` (key id `#key-1`).
2. **Issuer metadata** at `{credential_issuer}/.well-known/openid-credential-issuer` with `credential_issuer`, `token_endpoint`, `credential_endpoint`, `credential_configurations_supported`.
3. **Offer**: give the person a link `openid-credential-offer://?credential_offer_uri=https://…/offers/ID` (or QR) returning `{credential_issuer, credential_configuration_ids, grants:{pre-authorized_code}}`.
4. **Token endpoint** (form POST) → `{access_token, c_nonce}`.
5. **Credential endpoint**: verify the holder's proof JWT (`openid4vci-proof+jwt`, `aud` = your issuer, `nonce` = c_nonce, `kid` = holder DID URL you can resolve), then return an **SD-JWT** credential:
   - header `{alg:"EdDSA", typ:"vc+sd-jwt", kid:"<issuer DID>#key-1"}`
   - payload: VC 2.0 fields (`@context`, `type`, `issuer`, `validFrom`, `validUntil`, `credentialSubject` with `_sd`), `iss`, `jti`, `cnf` (holder key from the proof), `credentialStatus` entries
6. **Status**: host a signed Bitstring Status List credential (`revocation`, `suspension`), and optionally the `CredentialRegistryEntry` endpoint for superseded/notes.
7. **Get listed**: ask the wallet operator to add your DID to the trust registry for the credential types you issue.

`src/services/issuer.js` is a compact reference. `examples/walkthrough.mjs` shows step 5's cryptography with the library.

## 4. Build your own **verifier** (a bank or financing app)

1. did:web identity and key (as above, under `/verifiers/…` or your own path).
2. Create a request object: sign a JWT `typ: oauth-authz-req+jwt`, `kid: <your DID>#key-1`, payload as in [CONSENT-AND-SHARING.md](CONSENT-AND-SHARING.md#3-what-a-request-looks-like). Keep the nonce and state; set a short `exp`.
3. Serve it at a URL (`content-type: application/oauth-authz-req+jwt`) and give the person `https://<wallet>/#/present?request_uri=<url>` (or a QR).
4. Receive the `direct_post`. For each presentation: verify per RFC 9901 (see `src/lib/sdjwt.js` → `verifySdJwt`) with `expectKb: {aud: <your DID>, nonce}`, then check validity, schema, issuer trust and status.
5. Apply **your** business rules (the cross-checks in `verifier.js` are an example). The decision to lend or act is yours.
6. Optionally accept signed notices at your `notify_url`.

Reuse: `verifyCredential` in `src/services/verify.js` is the whole pipeline; lift it if you are on Node.

## 5. Add a new **credential type** (no code)

Sign in as admin → **Credential types** → register JSON like `examples/credential-type.example.json`:

| Field | Meaning |
|---|---|
| `type` | Name (letters/digits). Appears in the credential `type` array |
| `subject_schema` | JSON Schema for `credentialSubject` (checked on receipt) |
| `sd_claims` | Claims the holder may hide. Anything not listed is always visible |
| `refs` | Link keys: `{ "iec": "iec", "invoiceNumber": "invoiceNumber" }` = link credentials that share these values |
| `holder_kind` | `entity` (belongs to the company) or `signer` (belongs to one named person, like a DSA) |
| `versioned` | If true, a higher `version` from the same issuer supersedes the old one |
| `default_validity_days` | Used by the test-kit issuer |

Then add the issuer's DID to **Trust registry** for that type. The issuer console, wallet and verifier test kit pick it up automatically. API: `POST /api/admin/credential-types`.

Any link key you define links credentials in the same wallet and shows them under "Linked credentials" (labelled with the key name; `invoiceNumber` and `shippingBillNumber` get friendlier labels). The `iec` key links an entity's identity and authority credentials to everything else.

## 6. Change the trust model

- Default: the **local registry** (Admin → Trust registry).
- External: set `TRUST_REGISTRY_URL`. The wallet calls `GET {url}/issuers?did=<issuer DID>&type=<type>` and expects `{"trusted": true|false, "name": "…"}`. Results are cached 60 seconds. If the call fails the issuer is treated as **not** trusted.
- To plug in another mechanism (a signed list, ETSI trust lists, OpenID Federation), change `isTrusted()` in `src/services/trust.js` only.

## 7. Move private keys to an HSM or cloud KMS

All signing goes through `src/lib/keystore.js` (`createKey`, `getSigner`, `getPublicJwk`). A `signer` is `{ kid, publicJwk, sign(data), signJwt(header, payload) }`. Replace the file with one that asks your KMS to sign (Ed25519 is supported by AWS KMS, Google Cloud KMS and most HSMs) and nothing else changes. Encrypted-at-rest credential storage uses `MASTER_KEY` (`lib/crypto.js`); for KMS envelope encryption replace `encrypt`/`decrypt` there.

## 8. Swap or extend pieces

| You want to | Change |
|---|---|
| Add single sign-on / MFA | `middleware.js` + `routes/wallet.js` auth routes; keep the session cookie shape |
| Send email invites | `services/accounts.js` (members), add a mail sender |
| Another DID method (did:web only today) | `lib/did.js` `resolveDid` |
| Another credential format (all five live in `lib/sdjwt.js`, `lib/formats.js`, `lib/mdoc.js`) | add to `lib/`, call from `services/verify.js`, `services/present.js` and `issuer.js`; add a both-way check to `interop/cross-check.mjs` |
| Another database | `db.js` exposes `query/one/exec/tx`; migrations are plain SQL |
| Multiple server instances | Replace the in-process status refresh timer in `server.js` with a job queue or an advisory lock |
| Mobile app | Use the REST API (`API.md`); the protocol endpoints already work for any wallet client |

## 9. Test

- `test/crypto.test.js`: SD-JWT, tampering, replay, status list, encryption.
- `test/safefetch.test.js`: outbound calls to internal addresses refused.
- `test/e2e.test.js`: boots the real server and runs the whole journey over HTTP (issuance, linking, trust, authority vs consent, forged requests, replay, duplicate financing, notes, versions, revocation, notices, security, audit).
- Real PostgreSQL: `DATABASE_URL=postgres://… npm test`.

Add a test for every behaviour you add. CI runs `npm test` on every push.

## 10. Conventions

- ES modules, no build step, no TypeScript (to keep the barrier low; type definitions are welcome as a contribution).
- Services throw `HttpError` helpers (`bad`, `forbidden`, `notFound`) with a stable `code`.
- Anything that fetches a URL supplied by someone else uses `lib/safefetch.js`.
- Everything that changes state calls `audit()`.
- Keep user-visible text plain and short. The wallet is used by exporters, not engineers.
