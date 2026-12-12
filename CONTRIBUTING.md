# Contributing

Thank you for helping. This project is meant to be forked, extended and learned from.

## Ways to help
- **Close a standards gap** listed in `docs/STANDARDS.md` ("Where we differ"): the OpenID4VCI authorisation-code flow, the Nonce endpoint, the full DCQL, `decentralized_identifier:` client ids, encrypted responses, SD-JWT VC (`dc+sd-jwt`), mdoc, DC API.
- **Interoperability tests** with other wallets, issuers and verifiers. Publish what worked and what did not.
- **Security**: reviews, threat modelling, fuzzing. See `SECURITY.md` for how to report.
- **Back-ends**: KMS/HSM key store, other databases, multi-instance job locking.
- **Front-end**: accessibility, translations (Hindi, Gujarati and others), mobile layout.
- **Credential types** for other trade documents (bill of lading, certificate of origin, eBRC, insurance).
- **Docs**: clearer explanations, translations, diagrams.

## How to work
1. Fork and create a branch.
2. `npm install`, then `npm test` must pass before you start.
3. Make a focused change. Add or update a test that fails without your change.
4. Update the docs that describe the behaviour (`docs/`), including `STANDARDS.md` if you change how a standard is used.
5. Open a pull request describing what changed and why.

## Style
- Plain ES modules, no build step. Keep dependencies few and well known; justify any new one.
- Keep `lib/` free of business rules and `routes/` free of logic (see `docs/DEVELOPER-GUIDE.md`).
- All outbound HTTP through `src/lib/safefetch.js`. All state changes through `audit()`.
- User-facing text: short, plain, no jargon.

## Licence
By contributing you agree your contribution is licensed under Apache-2.0 (see `LICENSE`).
