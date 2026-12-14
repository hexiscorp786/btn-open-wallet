# Post-quantum standards: what BTN Open Wallet supports

State: December 2026. Live report in the app: **Security → Standards coverage** (admins), `GET /api/admin/security/standards`.
Public summary for peers: `GET /.well-known/btn-crypto`.

## One switch: `PQ_PROFILE`

| Profile | Signature | Backup signature (checkpoints) | Encryption offered | TLS groups | For |
|---|---|---|---|---|---|
| `balanced` (default) | ML-DSA-65 | SLH-DSA-SHA2-128s | X-Wing (ML-KEM-768 + X25519) | X25519MLKEM768, SecP256r1MLKEM768 | NIST, EU, Germany, France, UK, Canada, Japan |
| `high` | ML-DSA-87 | SLH-DSA-SHA2-256s | ML-KEM-1024 + P-384, X-Wing | SecP384r1MLKEM1024, then the above | NSA CNSA 2.0, Australia ASD, India CII |

Each setting can still be overridden: `PQ_SIGNATURE_ALG`, `PQ_BACKUP_SIGNATURE_ALG`. `PQ_ALLOW_PURE_KEM` (default `false`) accepts standalone ML-KEM; Germany and France want hybrid only. `PQ_EXPERIMENTAL` (default `false`) enables FN-DSA.

## Algorithms

| Standard | Status | In BTN |
|---|---|---|
| FIPS 203 ML-KEM-512/768/1024 | final | Yes (JWE). Offered only inside hybrids unless `PQ_ALLOW_PURE_KEM` |
| FIPS 204 ML-DSA-44/65/87 | final | Yes |
| FIPS 205 SLH-DSA, 12 sets (SHA2 and SHAKE, 128/192/256, s and f) | final | Yes |
| Hybrids X-Wing, ML-KEM-768+P-256, ML-KEM-1024+P-384 | IETF drafts | Yes |
| TLS groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | IETF draft | Yes, when the Node/OpenSSL build knows them (OpenSSL 3.5+) |
| FIPS 206 FN-DSA (Falcon) | draft | Experimental, off by default |
| LMS / XMSS (SP 800-208) | final | **No.** Stateful keys are unsafe on servers with replicas or restores; meant for firmware signing |
| HQC | selected 2025, draft pending | **No** |
| FrodoKEM, Classic McEliece (BSI, ANSSI) | ISO track | **No.** No audited JavaScript library |
| KpqC: HAETAE, AIMer, SMAUG-T, NTRU+ (Korea) | national | **No** |

Missing algorithms plug in with `registerAlgorithm(kind, name, implementation)` in `src/lib/jose.js` when a vetted library exists.

## Countries and bodies

| Body | Key dates | BTN |
|---|---|---|
| US NIST (IR 8547) | deprecate RSA/ECC 2030, disallow 2035 | Covered. LMS/XMSS missing |
| US NSA CNSA 2.0 | new national-security acquisitions 2027, 2030, 2033, 2035 | **Partial**: ML-KEM-1024 and ML-DSA-87 work (`high`); SHA-256 still in the registry chain (CNSA wants SHA-384/512); no LMS/XMSS |
| EU NIS Cooperation Group roadmap | start 2026, high-risk 2030, all 2035 | Covered |
| Germany BSI TR-02102-1 | hybrid required | Covered. Needs a hybrid TLS group (OpenSSL 3.5+). FrodoKEM missing |
| France ANSSI | hybrid required; certification stops for non-PQC products from 2027 | Covered. FrodoKEM missing |
| UK NCSC | 2028 / 2031 / 2035 | Covered |
| Canada CCCS ITSM.40.001 | 2031 / 2035 | Covered |
| Australia ASD | stop RSA/ECC 2030 | Covered with `high` |
| India DST National Quantum Mission task force | CII 2027-2029, enterprises 2033 | Covered; advisory. CERT-In CBOM field conformance not checked |
| Japan | 2035 target (reported) | Covered; confirm against current NCO guidance |
| South Korea KpqC | national algorithms | **Gap**: none of the four implemented |
| China | no PQC standard yet | Nothing to implement; watch |

## Known gaps, stated plainly

1. No LMS/XMSS, HQC, FrodoKEM, Classic McEliece or KpqC.
2. FN-DSA is experimental until FIPS 206 is final.
3. SHA-256 is still used in the registry hash chain and anchors.
4. Hybrid TLS groups could not be tested on Node builds with OpenSSL 3.0; the group probe returns an empty list there and BTN falls back to classical groups.
5. The post-quantum code uses `@noble/post-quantum` (audited, not FIPS-validated).
6. Dates and country guidance come from public sources as of December 2026; check the primary source before relying on a row.
