# API

Machine-readable description of the public protocol endpoints: [`openapi.yaml`](openapi.yaml). Standards used and where we differ: [STANDARDS.md](STANDARDS.md).

All JSON. Application API lives under `/api` and needs a session cookie (browser) or `Authorization: Bearer <session token>` plus, for cookie sessions, the header `X-Requested-With: BTNOpenWallet` on writes. Protocol endpoints (below) are public.

## Sign in
| | |
|---|---|
| `POST /api/auth/login` `{email,password}` | start a session |
| `POST /api/auth/register` `{email,name,password,entityName,iec}` | only if `ALLOW_SIGNUP=true`; creates user and wallet |
| `GET /api/auth/me` | user, wallets, feature flags |
| `POST /api/auth/password` `{current,next}` | |

## Wallet (`/api/wallets/:wid/…`, member of that wallet)
| | role |
|---|---|
| `GET /` info, members | any |
| `POST /members` `{email,name,password,role,designation}` / `DELETE /members/:uid` | owner |
| `GET /credentials?type=&history=1` | any |
| `GET /credentials/:id` details, version history, linked credentials, derived net value, check results | any |
| `POST /credentials/:id/refresh` re-check status now | any |
| `GET /credentials/:id/export` | owner |
| `DELETE /credentials/:id` | owner |
| `POST /receive` `{offer, signerUserId?}` collect a credential from an OpenID4VCI offer | owner, signer |
| `POST /import` `{credential}` store a credential obtained elsewhere (must be bound to a key held here) | owner |
| `POST /presentations/resolve` `{request}` read a verifier's request and list matching credentials | owner, signer |
| `POST /presentations/approve` `{request, selections:{queryId:{credentialId, reveal:[claims]}}, allowUpdates}` | owner, signer |
| `POST /presentations/decline` `{request}` | owner, signer |
| `POST /exchange/requests` `{purpose, query:{credentials:[{id,type,claims:[{name}]}]}, retentionDays?, expiresMinutes?}` ask another wallet | owner, signer |
| `GET /exchange/requests`, `GET /exchange/requests/:id` (answers, verified), `DELETE /exchange/requests/:id` | owner, signer |
| `POST /credentials/:id/move` `{newHolder?}` ask the issuer to re-issue to another wallet; returns `{offerUri, deepLink, expiresAt}` | owner, or the signer it was issued to |
| `POST /presentations/approve` also takes `consent: {type: one_time\|time_bound\|standing, validUntil, validFrom, maxUses, retentionDays, thirdParty, crossBorder, allowUpdates}` | owner, signer |
| `GET /consents`, `GET /consents/:id` (terms, signed receipt, automatic answers, BTN events), `POST /consents/:id/revoke` | any / owner, signer |
| `GET /inbox` requests pushed by verifiers, with status (`pending`, `answered_auto`, …) | owner, signer |
| `POST /proofs` `{items:[{credentialId, reveal:[claims]}], purpose, purposeCode, audienceDid?, audienceName?, consentType, validUntil, maxViews?, thirdParty, crossBorder}` → `{link, apiUrl, expiresAt}` | owner, signer |
| `GET /proofs`, `POST /proofs/:id/revoke` | any / owner, signer |
| `GET /btn-events` this wallet's signed events, delivery and receipts, chain check; `POST /btn-events/sync` send now | any / owner |
| `GET /notifications`, `POST /notifications/read` | any |
| `GET /audit` | owner |

## Reference
`GET /api/consent-options` (consent types and purpose codes), `GET /api/btn-event-types`; admin: `POST /api/admin/btn/flush`, `GET /api/admin/btn/stats`; verifier kit: `POST /api/verifier/requests/:id/decision {decision}`, `GET /api/verifier/requests/:id/consent-status`, `POST /api/verifier/requests/:id/send-to-wallet {walletDid}`.
`GET /api/credential-types`, `GET /api/trust`, admin: `POST /api/admin/credential-types`, `POST|PATCH|DELETE /api/admin/trust`, `GET /api/admin/overview|audit|audit/verify`, `POST /api/admin/status-refresh`.

## Public protocol endpoints (for issuers, verifiers and other wallets)

**Open protocol endpoints (full list: [PROTOCOLS.md](PROTOCOLS.md))**
- OpenID4VCI: `/.well-known/openid-credential-issuer/issuers/:slug`, `/.well-known/oauth-authorization-server/issuers/:slug`, `/.well-known/jwt-vc-issuer/issuers/:slug`, `POST /issuers/:slug/par`, `GET /issuers/:slug/authorize`, `POST /issuers/:slug/token` (DPoP, attestation), `POST /issuers/:slug/nonce`, `POST /issuers/:slug/credential` (batch, deferred 202), `POST /issuers/:slug/deferred_credential`, `POST /issuers/:slug/notification`, `GET /issuers/:slug/token-status` (`application/statuslist+jwt`), `GET /vct/:type`, `GET /contexts/btn/v1`
- OpenID4VP: `GET|POST /verifier/requests/:id/object` (POST = `request_uri_method=post`), `POST /verifier/response/:id` (`vp_token`, `presentation_submission`, `id_token`, or encrypted `response`)
- Trust: `GET /trqp/metadata`, `POST /trqp/authorization`, `POST /trqp/recognition`; `GET /.well-known/openid-federation` (and per issuer / verifier / wallet provider), `GET /federation/fetch|list|resolve`, `POST /federation/trust_mark_status`; `GET /.well-known/did-configuration.json`
- UNTP: `GET /untp/documents/:id`, `GET /idr/iec/:iec` (`application/linkset+json`)
- Wallet API additions: `POST /receive` now takes `format`, `copies`, `txCode`, `flow` (`authorization_code`); `GET /pending`, `POST /pending/collect`; `POST /presentations/approve-login` (SIOPv2)
- Admin / kits: offers take `formats`, `txCode`, `deferredSeconds`; verifier requests take `kind`, `formats`, `clientIdPrefix`, `responseMode`, `transactionData`, `legacyPE`, `requestUriMethod`; `POST /api/issuer/issuers/:id/untp/dte`; `POST /api/trust/federation/verify`; `POST /api/trust/linked-domain`; `GET /api/verifier/requests/:id/dc-api-request`, `POST /api/verifier/requests/:id/dc-api`

**Wallet inbox, proofs, BTN registry**
- `POST /wallets/:wid/inbox` `{request_uri}`: a verifier pushes a signed request (found via the `BTNWalletInbox` service in the wallet DID document). Answered at once if a standing consent covers it (`answered_auto`), otherwise queued (`pending`).
- `GET /proofs/:id?k=` proof package (`vp_token`, `aud`, `nonce`, `consent_receipt`); `GET /proofs/:id/verify?k=` verified view; `POST /verify/presentation` check any package.
- `/btn-registry/*`: see [BTN-EVENTS.md](BTN-EVENTS.md#51-endpoints-public-pointers-and-hashes-only).

**Wallet-to-wallet (see [WALLET-TO-WALLET.md](WALLET-TO-WALLET.md))**
- `GET /wallets/:wid/exchange/requests/:rid/object` signed request object (OpenID4VP, `client_id` = the asking wallet's DID)
- `POST /wallets/:wid/exchange/response/:rid` the answer (`state`, `vp_token`), form-encoded or JSON
- `POST /issuers/:slug/reissue` `{move_request: <JWT typ el-move-request+jwt>}` returns `{offer_uri, deep_link, expires_at}` (advertised as `reissue_endpoint` in issuer metadata)

**Identities (did:web)**
- `GET /wallets/:id/did.json`, `GET /wallets/:id/users/:uid/did.json`
- test kits: `/issuers/:slug/did.json`, `/verifiers/:slug/did.json`

**Issuing a credential into a wallet (OpenID4VCI, pre-authorised code)**
1. Issuer gives the holder an offer: `{credential_issuer, credential_configuration_ids:[<type>], grants:{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"…"}}}`, directly or via `openid-credential-offer://?credential_offer_uri=…`.
2. Wallet reads `{credential_issuer}/.well-known/openid-credential-issuer` (needs `credential_issuer`, `token_endpoint`, `credential_endpoint`).
3. Wallet `POST token_endpoint` (form) with the grant → `{access_token, c_nonce}`.
4. Wallet `POST credential_endpoint` with `Authorization: Bearer`, body `{credential_configuration_id, proofs:{jwt:["<proof>"]}}` (the earlier `proof:{proof_type:"jwt", jwt}` is also accepted). The proof JWT: header `typ=openid4vci-proof+jwt, alg=EdDSA, kid=<holder DID URL>`; payload `iss, aud=<credential_issuer>, iat, nonce=<c_nonce>`. Holder DID must resolve (did:web).
5. Response `{credentials:[{credential:"<jwt>~<disclosures>~"}], credential:"…"}` (the single `credential` field repeats the first for older wallets).

The credential must be: VC 2.0 payload with `type:[VerifiableCredential, <Type>]`, `issuer`/`iss` = issuer DID, `jti`, `validFrom`, `validUntil`, `cnf:{kid,jwk}`, `credentialSubject` with `_sd` digests, `credentialStatus` entries as above, header `kid=<issuerDID>#key-1`. The type must be registered in the wallet (Credential types) and the issuer must be in the trust registry for it to be treated as trusted.

**Status (issuer hosts)**
- `GET <statusListCredential>` → `{"token":"<signed BitstringStatusListCredential JWT>"}`
- `GET <CredentialRegistryEntry id>` → `{status, supersededBy?, notes?[]}` (optional)

**Asking a wallet for credentials (OpenID4VP style)**
1. Verifier creates a signed request object (JWT, `typ=oauth-authz-req+jwt`, `kid=<verifier DID>#key-1`) with `client_id`(= verifier DID), `client_name`, `nonce`, `state`, `response_uri` (must be on the verifier DID's host), `purpose`, `exp`, `dcql_query:{credentials:[{id,type,required?,claims:[{name,required?}]}]}`, optional `notify_url`, `retention_days`.
2. Verifier serves it at a URL (`Content-Type: application/oauth-authz-req+jwt`) and shows the wallet link `https://<wallet>/#/present?request_uri=<url>` (or QR).
3. Wallet shows the exporter who is asking and lets them choose; then `POST response_uri` as `application/x-www-form-urlencoded` with `state`, `vp_token` (a JSON string: `{"<queryId>":["<sd-jwt>~<disclosures>~<kb-jwt>"]}`), `wallet_did`, `consent_id`. JSON bodies are accepted too, and a bare string instead of a one-item array.
4. Key-binding JWT: `typ=kb+jwt`, payload `iat, aud=<verifier DID>, nonce, sd_hash=base64url(sha256(<sd-jwt>~<disclosures>~))`, signed by the credential's `cnf` key.
5. Verifier verifies with the same rules (see `src/services/verify.js`) and answers 200 with any JSON.

**Update notices (wallet → verifier, only if the exporter allowed it)**
`POST notify_url {notice:"<jwt signed by the wallet DID>"}` with `event`, `jti`, `type`, `status`.


## Interoperability endpoints (public)

| Method and path | Purpose |
|---|---|
| `GET /wallet/metadata`, `GET /.well-known/openid4vp-wallet` | Wallet metadata: formats, verifier identities, endpoints |
| `GET /wallet/authorize?…` | OpenID4VP wallet authorization endpoint (opens the review screen) |
| `GET /wallet/credential_offer?…` | OpenID4VCI credential offer endpoint (opens the receive screen) |
| `GET /qr.svg?text=…` | QR image (SVG) of any link, up to 2000 characters |
| `GET /vc-api`, `POST /vc-api/credentials/verify`, `POST /vc-api/presentations/verify` | W3C VC API, no account |
| `POST /vc-api/credentials/issue`, `POST /vc-api/credentials/status` | W3C VC API, `Authorization: Bearer VC_API_TOKEN` |
| `GET /sdk/btn-wallet.js` | Web SDK for websites |

## Business wallet endpoints (public, from WE BUILD)

| Method and path | Purpose |
|---|---|
| `POST /wallets/:id/credential_offer` `{ credential_offer_uri \| credential_offer }` | Push an OpenID4VCI offer to a wallet (machine to machine). `Authorization: Bearer <offer secret>` if the owner set one |
| `POST /wallets/:id/deliveries` | Registered delivery of a document (sender proof, SubmissionAcceptance evidence). Answers with ContentConsignment evidence |
| `POST /wallets/:id/deliveries/:did/evidence` | Recipient's acceptance or rejection evidence back to the sender |
| `POST /erds/evidence/verify` | Check any delivery evidence (signature, ML-DSA companion, content) |
| `GET /.well-known/btn-directory`, `POST /directory/lookup { scheme, identifier, requester_proof }` | BTN Directory |
| `GET /catalogue`, `GET /catalogue/schemes/:type/schema` | Credential catalogue (TS11 shape) |
| `GET /trust/lote.json` · `.jwt` · `.jws` | List of Trusted Entities (ETSI TS 119 602) |
| `GET /.well-known/authzen-configuration`, `POST /trust/evaluation` | AuthZEN trust evaluation (signed decisions) |
| `GET /registrar/relying-parties/:id` | Relying party registration (what a registration certificate's `registry_uri` points at) |
| `GET /interop/webuild` | WE BUILD test bed self-check |

Signed-in: `/api/wallets/:id/offers` (+ `/accept`, `/decline`), `/endpoint`, `/rules` (`/receive`, `/share`), `/directory` (+ `/lookup`), `/deliveries` (+ `/accept`, `/reject`, `/document`), `/credentials/:cid/einvoice-check`, `/self-attestations`, `/wallet-unit-attestation`. Admin: `/api/admin/registrar`.

Signed-in API: `GET /api/interop` (profiles), `POST /api/interop/check-issuer { issuer }`, `POST /api/interop/check-request { request }` (read-only checks), `POST /api/wallets/{id}/import { credential }` (one credential, a JSON list, a VP or a credential response; answers `{ results: [{ ok, credential | error }] }`).
Details and examples: [INTEROPERABILITY.md](INTEROPERABILITY.md).


## Cryptography endpoints

- `GET /.well-known/btn-crypto` (public): profile, signature and encryption algorithms this deployment offers and accepts, TLS groups. No secrets.
- `GET /api/admin/security/standards` (admin): profile self-check, coverage per country or body with gaps, and the algorithm catalogue.
