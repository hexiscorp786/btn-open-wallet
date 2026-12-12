// Builds src/data/webuild-types.json from the WE BUILD attestation schemas in vendor/webuild/schemas
// (copied from github.com/webuild-consortium/webuild-attestation-rulebooks-catalog, Apache-2.0).
// Run: node scripts/import-webuild-types.mjs   (only needed when the vendored schemas change)
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = path.join(root, 'vendor/webuild/schemas');
const RULEBOOKS = 'https://github.com/webuild-consortium/webuild-attestation-rulebooks-catalog/tree/main/rulebooks';

// Claims that belong to the credential envelope, not the business data. The wallet and issuer set these.
const ENVELOPE = ['vct', 'iss', 'iat', 'exp', 'nbf', 'sub', 'jti', 'status', 'cnf', 'cryptographically_bound_to', '_sd', '_sd_alg'];
// Claims that are always shown (they say who issued it and what it is, not business data).
const ALWAYS_SHOWN = ['attestation_legal_category', 'issuing_authority', 'issuing_country', 'issuing_entity', 'schema_version', 'trust_anchor_url', 'trust_anchor'];

const TYPES = [
  ['ds001-ebwoid', 'EBWOIDCredential', 'EU Business Wallet Owner ID (EBWOID)', 'rb-ebwoid', { euid: 'euid' },
    'Identifies the legal person who owns a European Business Wallet (EUID, legal name). Issued by a business register.'],
  ['eInvoice', 'EInvoiceAttestation', 'eInvoice attestation (WE BUILD)', 'rb-eInvoice', { invoiceNumber: 'invoiceNumber', euid: 'seller.identifier.euid', invoiceHash: 'invoicePayloadHash' },
    'A seller-signed attestation that binds an EN 16931 e-invoice by its hash (invoicePayloadHash) and carries the key invoice terms. Checked with integrity rules IR-EI-01 to IR-EI-09.'],
  ['payment-terms', 'PaymentTermsAttestation', 'Payment terms (WE BUILD)', 'rb-payment-terms', {},
    'Agreed payment terms between a buyer and a supplier: due period, currency, Incoterm.'],
  ['company-info', 'CompanyInfoAttestation', 'Company information (WE BUILD)', 'rb-company-info', {}, 'Register information about a company, such as size and activity.'],
  ['vat-id', 'VATIDAttestation', 'VAT identification (EU)', 'rb-vat-id', {}, 'Confirms a VAT registration. The Indian equivalent is the GSTIN.'],
  ['authorised-signatories', 'AuthorisedSignatoriesAttestation', 'Authorised signatories (WE BUILD)', 'rb-authorised-signatories', {}, 'Who may sign for the company, and how (alone or jointly).'],
  ['iban-ov', 'BankAccountAttestation', 'Bank account ownership (IBAN)', 'rb-iban-ov', {}, 'A bank confirms that the company owns this account.'],
  ['ubo', 'UBOAttestation', 'Ultimate beneficial owners (WE BUILD)', 'rb-ubo', {}, 'The people who ultimately own or control the company.'],
  ['ownership', 'OwnershipAttestation', 'Ownership (WE BUILD)', 'rb-ownership', {}, 'Who owns the company.'],
  ['control', 'ControlAttestation', 'Control (WE BUILD)', 'rb-control', {}, 'Who controls the company.'],
  ['esg-certificate', 'ESGCertificateAttestation', 'ESG certificate (WE BUILD)', 'rb-esg', {}, 'An environmental, social or governance certificate (for example EMAS or ISO 14001).'],
  ['approved-supplier', 'ApprovedSupplierAttestation', 'Approved supplier (WE BUILD)', 'rb-approved-supplier', {}, 'A buyer confirms that a supplier is approved, for a scope and period.'],
  ['service-provider-authorization', 'AuthorizedServiceProviderAttestation', 'Authorised service provider (WE BUILD)', 'rb-authorized-service-provider', {},
    'A company authorises a service provider (for example an accountant or e-invoicing provider) to act for it.'],
  ['duns', 'DUNSAttestation', 'D-U-N-S number', 'rb-duns', {}, 'Confirms the company\'s D-U-N-S number.'],
  ['site', 'SiteAttestation', 'Business site (WE BUILD)', 'rb-site', {}, 'A site (factory, warehouse, office) and its identifier. May be self-issued.'],
];

const out = [];
for (const [file, type, name, rulebook, refs, description] of TYPES) {
  const src = JSON.parse(readFileSync(path.join(dir, `${file}-sd-jwt.json`), 'utf8'));
  const props = src.properties || {};
  const vct = props.vct?.const || props.vct?.examples?.[0];
  const legal = props.attestation_legal_category?.const || props.attestation_legal_category?.enum?.[0] || null;
  // In W3C VCs "id" in the subject is the holder's DID, so a business claim called "id" is renamed here
  // (EBWOID: id -> euid) and renamed back on the wire in dc+sd-jwt, where WE BUILD wallets expect "id".
  const rename = (k) => (k === 'id' ? 'euid' : k);
  const dcAliases = 'id' in props ? { euid: 'id' } : null;
  const business = Object.fromEntries(Object.entries(props).filter(([k]) => !ENVELOPE.includes(k)).map(([k, v]) => [rename(k), v]));
  const schema = { type: 'object', additionalProperties: true, properties: business, required: (src.required || []).map(rename).filter((k) => !ENVELOPE.includes(k) && k in business) };
  if (src.$defs) schema.$defs = src.$defs;
  if (src.allOf) schema.allOf = src.allOf;
  out.push({
    type, display_name: name, description, holder_kind: 'entity', versioned: false, default_validity_days: 365,
    subject_schema: schema, sd_claims: Object.keys(business).filter((k) => !ALWAYS_SHOWN.includes(k)), refs,
    vct, ...(dcAliases ? { dc_aliases: dcAliases } : {}), ecosystem: 'webuild', legal_category: legal, rulebook_url: `${RULEBOOKS}/${rulebook}`, source_schema: `vendor/webuild/schemas/${file}-sd-jwt.json`, schema_version: src.version || null,
  });
}
mkdirSync(path.join(root, 'src/data'), { recursive: true });
writeFileSync(path.join(root, 'src/data/webuild-types.json'), `${JSON.stringify(out, null, 1)}\n`);
console.log(`Wrote ${out.length} WE BUILD types`);
