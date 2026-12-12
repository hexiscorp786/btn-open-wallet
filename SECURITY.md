# Security

## Reporting a vulnerability
Please **do not open a public issue** for a security problem. Use GitHub's *Security → Report a vulnerability* (private advisory) on this repository. Include what you found, how to reproduce it, and the impact. We aim to acknowledge within a few working days.

## Status
This is a reference implementation and has **not** had an independent security review or penetration test. Do not put real credentials or personal data into a deployment until you have had one.

## What is already built in
Encryption at rest (AES-256-GCM) for keys and credentials; scrypt password hashing and account lockout; HttpOnly SameSite session cookies and a CSRF header; strict Content-Security-Policy; rate limits; SSRF-guarded outbound requests (https only, private addresses refused); single-use, expiring offers; proof-of-possession on issuance; nonce and audience binding on presentations; hash-chained audit log.

## Known gaps (please read)
- Private keys are encrypted in the database, not in an HSM/KMS.
- No multi-factor authentication or single sign-on.
- `MASTER_KEY` rotation is not implemented.
- Single-instance background job.
- Protocols are a profile of OpenID4VCI/VP and have not been through conformance testing.

## Operator checklist
Use https only; set a strong `MASTER_KEY` and back it up separately; use a managed PostgreSQL with backups; switch off the issuer/verifier test kits, demo data and (if not needed) sign-up; restrict who is administrator; monitor `/healthz` and the audit log.
