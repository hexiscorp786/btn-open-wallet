// ----------------------------------------------------------------------------
// Post-quantum standards catalogue, national profiles and the coverage report.
//
// Pure data and small functions, no imports, so config.js can use it. It answers three questions:
//   1. Which algorithms exist, who standardised them, how final are they, and does BTN implement them?
//   2. What does each country / body ask for, by when, and how much of it does BTN cover?
//   3. Which BTN profile (balanced | high) fits, and does this deployment's configuration actually meet it?
//
// Facts here were checked against the primary sources named in `source` (NIST, NSA, European Commission, BSI,
// ANSSI, NCSC, CCCS, ASD, DST, KISA/NIS) as of December 2026. Standards move: re-check before relying on a date.
// ----------------------------------------------------------------------------

const slh = [];
for (const hash of ['SHA2', 'SHAKE']) {
  for (const bits of [128, 192, 256]) {
    for (const v of ['s', 'f']) {
      slh.push({ id: `SLH-DSA-${hash}-${bits}${v}`, kind: 'signature', family: 'hash-based (stateless)', standard: 'FIPS 205', body: 'NIST', status: 'final',
        level: bits === 128 ? 1 : bits === 192 ? 3 : 5, impl: 'yes', jose: `SLH-DSA-${hash}-${bits}${v}`, note: v === 's' ? 'small signatures, slow to sign' : 'fast to sign, larger signatures' });
    }
  }
}

/** Every algorithm BTN knows about. impl: yes | experimental | no. */
export const ALGORITHMS = [
  { id: 'ML-DSA-44', kind: 'signature', family: 'lattice', standard: 'FIPS 204', body: 'NIST', status: 'final', level: 2, impl: 'yes', jose: 'ML-DSA-44', note: 'used for JSON-LD hybrid proofs (PQ_HYBRID)' },
  { id: 'ML-DSA-65', kind: 'signature', family: 'lattice', standard: 'FIPS 204', body: 'NIST', status: 'final', level: 3, impl: 'yes', jose: 'ML-DSA-65', note: 'default companion signature (balanced profile)' },
  { id: 'ML-DSA-87', kind: 'signature', family: 'lattice', standard: 'FIPS 204', body: 'NIST', status: 'final', level: 5, impl: 'yes', jose: 'ML-DSA-87', note: 'companion signature in the high profile (CNSA 2.0 level)' },
  ...slh,
  { id: 'FN-DSA-512', kind: 'signature', family: 'lattice (NTRU)', standard: 'FIPS 206 (Falcon)', body: 'NIST', status: 'draft', level: 1, impl: 'experimental', jose: 'FN-DSA-512', note: 'standard not final; off unless PQ_EXPERIMENTAL=true; not for production' },
  { id: 'FN-DSA-1024', kind: 'signature', family: 'lattice (NTRU)', standard: 'FIPS 206 (Falcon)', body: 'NIST', status: 'draft', level: 5, impl: 'experimental', jose: 'FN-DSA-1024', note: 'standard not final; off unless PQ_EXPERIMENTAL=true; not for production' },
  { id: 'LMS', kind: 'signature', family: 'hash-based (stateful)', standard: 'NIST SP 800-208 / RFC 8554', body: 'NIST', status: 'final', level: 1, impl: 'no',
    why: 'Stateful: a signing key must never reuse a one-time key, which is unsafe on a server with replicas or restores. Meant for firmware signing, which BTN does not do.' },
  { id: 'XMSS', kind: 'signature', family: 'hash-based (stateful)', standard: 'NIST SP 800-208 / RFC 8391', body: 'NIST', status: 'final', level: 1, impl: 'no',
    why: 'Stateful, as LMS. Meant for firmware signing, which BTN does not do.' },
  { id: 'HAETAE', kind: 'signature', family: 'lattice', standard: 'KpqC', body: 'Korea (NIS / KpqC)', status: 'national', level: null, impl: 'no',
    why: 'No audited JavaScript implementation yet. Can be added with registerAlgorithm() when one exists.' },
  { id: 'AIMer', kind: 'signature', family: 'symmetric (MPC-in-the-head)', standard: 'KpqC', body: 'Korea (NIS / KpqC)', status: 'national', level: null, impl: 'no',
    why: 'No audited JavaScript implementation yet. Can be added with registerAlgorithm() when one exists.' },

  { id: 'ML-KEM-512', kind: 'kem', family: 'lattice', standard: 'FIPS 203', body: 'NIST', status: 'final', level: 1, impl: 'yes', jose: 'ML-KEM-512', note: 'pure ML-KEM; only with PQ_ALLOW_PURE_KEM=true' },
  { id: 'ML-KEM-768', kind: 'kem', family: 'lattice', standard: 'FIPS 203', body: 'NIST', status: 'final', level: 3, impl: 'yes', jose: 'ML-KEM-768', note: 'pure ML-KEM; only with PQ_ALLOW_PURE_KEM=true' },
  { id: 'ML-KEM-1024', kind: 'kem', family: 'lattice', standard: 'FIPS 203', body: 'NIST', status: 'final', level: 5, impl: 'yes', jose: 'ML-KEM-1024', note: 'pure ML-KEM; only with PQ_ALLOW_PURE_KEM=true' },
  { id: 'X-Wing', kind: 'hybrid-kem', family: 'lattice + X25519', standard: 'draft-connolly-cfrg-xwing-kem', body: 'IETF / CFRG', status: 'draft', level: 3, impl: 'yes', jose: 'X-Wing', note: 'default for encrypted answers (ML-KEM-768 + X25519)' },
  { id: 'ML-KEM-768-P256', kind: 'hybrid-kem', family: 'lattice + P-256', standard: 'FIPS 203 + draft-ietf-tls-ecdhe-mlkem', body: 'NIST / IETF', status: 'draft', level: 3, impl: 'yes', jose: 'ML-KEM-768-P256', note: 'hybrid with NIST P-256 (the combination BSI lists for TLS: SecP256r1MLKEM768)' },
  { id: 'ML-KEM-1024-P384', kind: 'hybrid-kem', family: 'lattice + P-384', standard: 'FIPS 203 + draft-ietf-tls-ecdhe-mlkem', body: 'NIST / IETF', status: 'draft', level: 5, impl: 'yes', jose: 'ML-KEM-1024-P384', note: 'high profile (CNSA 2.0 level: SecP384r1MLKEM1024)' },
  { id: 'X25519MLKEM768', kind: 'tls-group', family: 'lattice + X25519', standard: 'draft-ietf-tls-ecdhe-mlkem', body: 'IETF', status: 'draft', level: 3, impl: 'yes', note: 'TLS 1.3 group; needs OpenSSL 3.5+ (Node 22.20+)' },
  { id: 'SecP256r1MLKEM768', kind: 'tls-group', family: 'lattice + P-256', standard: 'draft-ietf-tls-ecdhe-mlkem', body: 'IETF', status: 'draft', level: 3, impl: 'yes', note: 'TLS 1.3 group; needs OpenSSL 3.5+' },
  { id: 'SecP384r1MLKEM1024', kind: 'tls-group', family: 'lattice + P-384', standard: 'draft-ietf-tls-ecdhe-mlkem', body: 'IETF', status: 'draft', level: 5, impl: 'yes', note: 'TLS 1.3 group; needs OpenSSL 3.5+' },
  { id: 'HQC', kind: 'kem', family: 'code-based', standard: 'NIST (draft standard pending)', body: 'NIST', status: 'selected', level: null, impl: 'no',
    why: 'NIST selected it in March 2025 as a backup KEM; the draft standard is not published yet. It will be added when a final spec and an audited library exist.' },
  { id: 'FrodoKEM', kind: 'kem', family: 'lattice (unstructured)', standard: 'ISO/IEC 18033-2 (amendment in progress)', body: 'ISO; recommended by BSI, ANSSI', status: 'national', level: null, impl: 'no',
    why: 'Recommended by Germany and France as a conservative extra. No audited JavaScript implementation. Add with registerAlgorithm() when one exists.' },
  { id: 'Classic McEliece', kind: 'kem', family: 'code-based', standard: 'ISO/IEC 18033-2 (amendment in progress)', body: 'ISO', status: 'national', level: null, impl: 'no',
    why: 'Huge public keys; BSI now advises against new designs. Not planned.' },
  { id: 'SMAUG-T', kind: 'kem', family: 'lattice', standard: 'KpqC', body: 'Korea (NIS / KpqC)', status: 'national', level: null, impl: 'no',
    why: 'No audited JavaScript implementation yet. Can be added with registerAlgorithm() when one exists.' },
  { id: 'NTRU+', kind: 'kem', family: 'lattice (NTRU)', standard: 'KpqC', body: 'Korea (NIS / KpqC)', status: 'national', level: null, impl: 'no',
    why: 'No audited JavaScript implementation yet. Can be added with registerAlgorithm() when one exists.' },
];
export const algorithm = (id) => ALGORITHMS.find((a) => a.id === id) || null;
export const isImplemented = (id) => algorithm(id)?.impl === 'yes' || algorithm(id)?.impl === 'experimental';

export const SLH_DSA_SETS = slh.map((a) => a.id);
export const ML_DSA_SETS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
export const BACKUP_SIGNATURE_SETS = SLH_DSA_SETS;

// ---------------------------------------------------------------- BTN profiles
// A profile sets BTN's defaults. Any single setting can still be overridden with its own environment variable.
export const PROFILES = {
  balanced: {
    label: 'Balanced (NIST category 3)',
    summary: 'ML-DSA-65 companion signatures, SLH-DSA-SHA2-128s checkpoints, X-Wing (ML-KEM-768 + X25519) encryption, AES-128/256-GCM',
    sig: 'ML-DSA-65', backupSig: 'SLH-DSA-SHA2-128s',
    kemOffer: ['X-Wing'], kemPureOffer: ['ML-KEM-768'], kemPrefer: ['X-Wing', 'ML-KEM-768-P256', 'ML-KEM-1024-P384', 'ML-KEM-768', 'ML-KEM-1024', 'ML-KEM-512'],
    enc: ['A128GCM', 'A256GCM'],
    tls: ['X25519MLKEM768', 'SecP256r1MLKEM768'],
  },
  high: {
    label: 'High (NIST category 5, CNSA 2.0 level)',
    summary: 'ML-DSA-87 companion signatures, SLH-DSA-SHA2-256s checkpoints, ML-KEM-1024 + P-384 hybrid encryption, AES-256-GCM first',
    sig: 'ML-DSA-87', backupSig: 'SLH-DSA-SHA2-256s',
    kemOffer: ['ML-KEM-1024-P384', 'X-Wing'], kemPureOffer: ['ML-KEM-1024'], kemPrefer: ['ML-KEM-1024-P384', 'ML-KEM-1024', 'X-Wing', 'ML-KEM-768-P256', 'ML-KEM-768', 'ML-KEM-512'],
    enc: ['A256GCM', 'A128GCM'],
    tls: ['SecP384r1MLKEM1024', 'X25519MLKEM768', 'SecP256r1MLKEM768'],
  },
};
export const PROFILE_ALIASES = { nist: 'balanced', uk: 'balanced', ncsc: 'balanced', ca: 'balanced', jp: 'balanced', eu: 'balanced', bsi: 'balanced', anssi: 'balanced', cnsa2: 'high', cnsa: 'high', asd: 'high', au: 'high', india: 'high', in: 'high', dst: 'high' };
export const resolveProfile = (name) => {
  const n = String(name || '').trim().toLowerCase();
  return PROFILES[n] ? n : PROFILE_ALIASES[n] || 'balanced';
};

// ---------------------------------------------------------------- jurisdictions
// kem / sig: what the body recommends. BTN "covers" a jurisdiction when it implements at least one recommended KEM and one
// recommended signature; anything it does not implement is listed as a gap, with the reason from ALGORITHMS.
// needs: configuration conditions checked against this deployment (see evalNeed).
export const JURISDICTIONS = [
  { id: 'us-nist', name: 'United States: NIST', region: 'US', instrument: 'FIPS 203, 204, 205 (Aug 2024); SP 800-208; IR 8547 transition', source: 'csrc.nist.gov',
    kem: ['ML-KEM-768', 'ML-KEM-1024'], sig: ['ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHA2-192s', 'SLH-DSA-SHA2-256s', 'LMS', 'XMSS'], hybrid: 'allowed',
    dates: [{ on: '2030-12-31', what: 'Quantum-vulnerable public-key algorithms (RSA, ECC) deprecated (NIST IR 8547 draft)' }, { on: '2035-12-31', what: 'Quantum-vulnerable algorithms disallowed (NIST IR 8547 draft)' }],
    force: 'Federal standards; IR 8547 timeline is a draft', profile: 'balanced', needs: [], caveats: [],
    pending: 'FN-DSA (FIPS 206) and HQC are not final yet; BTN has FN-DSA as an experimental option only.' },
  { id: 'us-cnsa2', name: 'United States: NSA CNSA 2.0', region: 'US', instrument: 'CNSA 2.0 suite and FAQ (National Security Systems)', source: 'media.defense.gov / nsa.gov',
    kem: ['ML-KEM-1024'], sig: ['ML-DSA-87', 'LMS', 'XMSS'], hybrid: 'allowed (interim)',
    dates: [{ on: '2027-01-01', what: 'New National Security System acquisitions must be CNSA 2.0 compliant' }, { on: '2030-12-31', what: 'Software/firmware signing and networking equipment: CNSA 2.0 only' }, { on: '2033-12-31', what: 'Browsers, servers, cloud, operating systems: CNSA 2.0 only' }, { on: '2035-12-31', what: 'All National Security Systems quantum-resistant (NSM-10)' }],
    force: 'Binding for US National Security Systems and their suppliers', profile: 'high', partial: true, needs: ['level5', 'aes256-first'],
    caveats: ['CNSA 2.0 requires SHA-384 or SHA-512; the BTN registry chain and anchors use SHA-256 (a known gap)', 'LMS/XMSS (firmware and software signing only) are not implemented'] },
  { id: 'eu', name: 'European Union: Commission and NIS Cooperation Group', region: 'EU', instrument: 'Recommendation (EU) 2024/1101; Coordinated Implementation Roadmap (June 2025); ETSI TS 103 744 hybrid key exchange', source: 'digital-strategy.ec.europa.eu',
    kem: ['ML-KEM-768', 'ML-KEM-1024', 'FrodoKEM'], sig: ['ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-192s', 'SLH-DSA-SHA2-256s', 'LMS', 'XMSS'], hybrid: 'recommended',
    dates: [{ on: '2026-12-31', what: 'Every Member State has its PQC roadmap and has started moving' }, { on: '2030-12-31', what: 'High-risk use cases (critical infrastructure, finance, health, transport) migrated' }, { on: '2035-12-31', what: 'As many systems as feasible migrated' }],
    force: 'Coordinated recommendation; Member States and sector rules make it binding', profile: 'balanced', needs: ['hybrid'], caveats: [] },
  { id: 'de-bsi', name: 'Germany: BSI', region: 'EU', instrument: 'TR-02102-1 (version 2026-01) and TR-02102-2 (TLS); national roadmap (Sep 2026)', source: 'bsi.bund.de',
    kem: ['ML-KEM-768', 'ML-KEM-1024', 'FrodoKEM'], sig: ['ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-192s', 'SLH-DSA-SHA2-256s', 'LMS', 'XMSS'], hybrid: 'required',
    dates: [{ on: '2030-12-31', what: 'High-risk applications quantum-safe (national roadmap)' }, { on: '2031-12-31', what: 'Classical key agreement only acceptable together with a post-quantum one (TR-02102-1 2026-01)' }],
    force: 'Technical guideline; federal and regulated sectors treat it as binding', profile: 'balanced', needs: ['hybrid', 'tls-hybrid'],
    caveats: ['Classic McEliece: BSI advises against new designs, so not implemented'] },
  { id: 'fr-anssi', name: 'France: ANSSI', region: 'EU', instrument: 'Position papers on hybridisation (2023, 2025); certification policy', source: 'cyber.gouv.fr',
    kem: ['ML-KEM-768', 'ML-KEM-1024', 'FrodoKEM'], sig: ['ML-DSA-65', 'ML-DSA-87', 'FN-DSA-512', 'FN-DSA-1024', 'LMS', 'XMSS'], hybrid: 'required',
    dates: [{ on: '2027-01-01', what: 'Security products without post-quantum support stop being certified (announced 2026)' }, { on: '2030-12-31', what: 'Buy quantum-safe products only (announced 2026)' }],
    force: 'Certification policy for products sold to the French State', profile: 'balanced', needs: ['hybrid'], caveats: [] },
  { id: 'uk-ncsc', name: 'United Kingdom: NCSC', region: 'UK', instrument: 'Timelines for migration to post-quantum cryptography (Mar 2025)', source: 'ncsc.gov.uk',
    kem: ['ML-KEM-768'], sig: ['ML-DSA-65', 'SLH-DSA-SHA2-128s', 'LMS', 'XMSS'], hybrid: 'allowed',
    dates: [{ on: '2028-12-31', what: 'Discovery done and migration plan agreed' }, { on: '2031-12-31', what: 'Highest-priority migration complete' }, { on: '2035-12-31', what: 'Migration complete' }],
    force: 'Guidance; not a statutory deadline', profile: 'balanced', needs: [], caveats: [] },
  { id: 'ca-cccs', name: 'Canada: Cyber Centre', region: 'CA', instrument: 'ITSM.40.001 Roadmap for the Government of Canada (2025)', source: 'cyber.gc.ca',
    kem: ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'], sig: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s'], hybrid: 'not specified',
    dates: [{ on: '2031-12-31', what: 'High-priority systems migrated' }, { on: '2035-12-31', what: 'All remaining systems migrated' }],
    force: 'Government of Canada roadmap', profile: 'balanced', needs: [], caveats: [] },
  { id: 'au-asd', name: 'Australia: ASD', region: 'AU', instrument: 'Information Security Manual: cryptography (2025)', source: 'cyber.gov.au',
    kem: ['ML-KEM-768', 'ML-KEM-1024'], sig: ['ML-DSA-65', 'ML-DSA-87'], hybrid: 'allowed, not recommended',
    dates: [{ on: '2030-12-31', what: 'Stop using traditional asymmetric cryptography (RSA, ECC)' }],
    force: 'ISM controls for Australian government systems', profile: 'high', needs: ['level5', 'aes256-first'],
    caveats: ['ASD prefers ML-KEM-1024 and ML-DSA-87; run BTN with PQ_PROFILE=high'] },
  { id: 'in-dst', name: 'India: DST National Quantum Mission task force', region: 'IN', instrument: 'Quantum-Safe Ecosystem in India: Roadmap to Quantum Resiliency (final report May 2026)', source: 'dst.gov.in',
    kem: ['ML-KEM-768', 'ML-KEM-1024'], sig: ['ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-192s', 'SLH-DSA-SHA2-256s'], hybrid: 'recommended',
    dates: [{ on: '2027-12-31', what: 'Foundations in place for critical information infrastructure (CII)' }, { on: '2028-12-31', what: 'High-priority CII systems migrated' }, { on: '2029-12-31', what: 'CII fully migrated' }, { on: '2033-12-31', what: 'Other enterprises fully migrated' }],
    force: 'Advisory; sector regulators can make it binding', profile: 'high', needs: ['hybrid', 'cbom'],
    caveats: ['The roadmap prefers ML-KEM-1024; use PQ_PROFILE=high for CII', 'CERT-In asks for a Cryptography Bill of Materials; BTN provides a CycloneDX 1.6 CBOM (field-by-field conformance to the CERT-In template is not checked)'] },
  { id: 'jp', name: 'Japan: NCO / CRYPTREC', region: 'JP', instrument: 'Government migration target (reported); CRYPTREC follows the NIST algorithms; G7 Cybersecurity Working Group statement', source: 'nisc.go.jp / cryptrec.go.jp',
    kem: ['ML-KEM-768', 'ML-KEM-1024'], sig: ['ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s'], hybrid: 'allowed',
    dates: [{ on: '2035-12-31', what: 'Government migration target (reported)' }],
    force: 'Government guidance', profile: 'balanced', needs: [], caveats: ['Check the current NCO guidance; the exact algorithm list was not confirmed from the primary source'] },
  { id: 'kr-kpqc', name: 'South Korea: KpqC (NIS / KISA)', region: 'KR', instrument: 'KpqC competition winners (January 2025); KCMVP validation', source: 'kpqc.or.kr',
    kem: ['SMAUG-T', 'NTRU+'], sig: ['HAETAE', 'AIMer'], hybrid: 'not specified', dates: [],
    force: 'National standard algorithms', profile: null, needs: [],
    caveats: ['Korean public-sector systems must use the KpqC algorithms. BTN does not implement them yet (no audited JavaScript library); the registerAlgorithm() hook lets an operator add one'] },
  { id: 'cn', name: 'China: SCA / ICCS', region: 'CN', instrument: 'SM2, SM3, SM4 today; ICCS global call for post-quantum algorithms (Feb 2025); no PQC standard yet', source: 'sca.gov.cn / iccs.org.cn',
    kem: [], sig: [], hybrid: 'not specified', dates: [],
    force: 'National commercial-cryptography rules', profile: null, needs: [],
    caveats: ['No national post-quantum standard has been published, so there is nothing to implement yet. Watching.'] },
  { id: 'ietf', name: 'IETF / JOSE / COSE / TLS drafts', region: 'Internet', instrument: 'draft-ietf-cose-dilithium (ML-DSA), draft-ietf-cose-sphincs-plus (SLH-DSA), draft-ietf-jose-pqc-kem (ML-KEM), draft-ietf-tls-ecdhe-mlkem, draft-connolly-cfrg-xwing-kem', source: 'datatracker.ietf.org',
    kem: ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'X-Wing'], sig: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s'], hybrid: 'recommended', dates: [],
    force: 'Internet-Drafts; algorithm names and encodings may still change', profile: 'balanced', needs: [], caveats: ['Drafts can still change; BTN uses the draft algorithm names and will follow the final RFCs'] },
];

// ---------------------------------------------------------------- coverage and profile checks
/** Evaluate one named condition against a configuration. cfg: { pqProfile, pqAlg, pqBackupAlg, pqAllowPure, cryptoPolicy, tlsCertFile }, rt: { tlsGroups: [], cbom: true } */
export function evalNeed(need, cfg, rt = {}) {
  const prof = PROFILES[cfg.pqProfile] || PROFILES.balanced;
  switch (need) {
    case 'hybrid': return { ok: cfg.cryptoPolicy !== 'classic' && !cfg.pqAllowPure, text: 'Post-quantum is always combined with classical (no pure-PQ key exchange, policy is not "classic")' };
    case 'level5': return { ok: cfg.pqAlg === 'ML-DSA-87' && prof.kemOffer.some((k) => /1024/.test(k)), text: 'Category 5: ML-DSA-87 signatures and an ML-KEM-1024 key exchange offered (PQ_PROFILE=high)' };
    case 'aes256-first': return { ok: prof.enc[0] === 'A256GCM', text: 'AES-256-GCM is the first encryption choice' };
    case 'tls-hybrid': return { ok: (rt.tlsGroups || []).length > 0, text: `A hybrid ML-KEM TLS group is available (${(rt.tlsGroups || []).join(', ') || 'none: needs Node 22.20+ with OpenSSL 3.5'})` };
    case 'cbom': return { ok: rt.cbom !== false, text: 'Cryptography Bill of Materials (CycloneDX 1.6) available at /api/admin/security/cbom' };
    default: return { ok: true, text: need };
  }
}

/** Per jurisdiction: what BTN covers and what it does not. */
export function coverage(cfg, rt = {}) {
  return JURISDICTIONS.map((j) => {
    const kem = j.kem.map((id) => ({ id, impl: isImplemented(id), why: algorithm(id)?.why || null }));
    const sig = j.sig.map((id) => ({ id, impl: isImplemented(id), why: algorithm(id)?.why || null }));
    const haveKem = kem.some((k) => k.impl); const haveSig = sig.some((s) => s.impl);
    const gaps = [...kem, ...sig].filter((a) => !a.impl);
    const checks = j.needs.map((n) => ({ need: n, ...evalNeed(n, cfg, rt) }));
    const nothingToDo = !j.kem.length && !j.sig.length;
    // watch: nothing standardised yet | gap: none of its algorithms | partial: only KEM or only signature, a failed check or a known blocking gap
    // covered: at least one KEM and one signature, some alternatives missing | full: everything it lists is implemented
    let status;
    if (nothingToDo) status = 'watch';
    else if (!haveKem && !haveSig) status = 'gap';
    else if (!haveKem || !haveSig || j.partial || checks.some((c) => !c.ok)) status = 'partial';
    else status = gaps.length || j.caveats.length ? 'covered' : 'full';
    return { id: j.id, name: j.name, region: j.region, instrument: j.instrument, hybrid: j.hybrid, dates: j.dates, force: j.force, source: j.source, profile: j.profile, pending: j.pending || null,
      kem, sig, gaps: gaps.map((g) => ({ id: g.id, why: g.why })), caveats: j.caveats, checks, status };
  });
}

/** Deployment self-check for one BTN profile. */
export function checkProfile(name, cfg, rt = {}) {
  const key = resolveProfile(name); const p = PROFILES[key];
  const kem = [...p.kemOffer, ...(cfg.pqAllowPure ? p.kemPureOffer : [])];
  const items = [
    { ok: cfg.pqAlg === p.sig, text: `Companion signature is ${p.sig} (now ${cfg.pqAlg})` },
    { ok: cfg.pqBackupAlg === p.backupSig, text: `Registry checkpoints also use ${p.backupSig} (now ${cfg.pqBackupAlg})` },
    { ok: cfg.cryptoPolicy !== 'classic', text: `Crypto policy keeps post-quantum on (now ${cfg.cryptoPolicy})` },
    { ok: !cfg.pqAllowPure, text: 'No standalone ML-KEM: hybrid key exchange only (PQ_ALLOW_PURE_KEM=false)' },
    { ok: (rt.tlsGroups || []).length > 0, text: `Hybrid TLS group available: ${(rt.tlsGroups || []).join(', ') || 'none (needs Node 22.20+ with OpenSSL 3.5)'}` },
    { ok: !!cfg.tlsCertFile, text: cfg.tlsCertFile ? 'This server terminates TLS and offers the hybrid group itself' : 'TLS ends at your proxy or load balancer: enable the hybrid group there' },
  ];
  return { profile: key, label: p.label, summary: p.summary, offers: { kem, tls: p.tls, enc: p.enc }, items, ok: items.slice(0, 4).every((i) => i.ok) };
}

/** Ordered KEM algorithms a verifier offers under a profile. */
export const kemOffer = (cfg) => { const p = PROFILES[cfg.pqProfile] || PROFILES.balanced; return [...p.kemOffer, ...(cfg.pqAllowPure ? p.kemPureOffer : [])]; };
export const kemPreference = (cfg) => (PROFILES[cfg.pqProfile] || PROFILES.balanced).kemPrefer;
export const encPreference = (cfg) => (PROFILES[cfg.pqProfile] || PROFILES.balanced).enc;
/** Which of the candidate TLS groups the runtime supports (probe throws when OpenSSL does not know the group). */
export function pickTlsGroups(candidates, probe) {
  return candidates.filter((g) => { try { probe(g); return true; } catch { return false; } });
}
