import { createRequire } from 'node:module';
import { config } from '../config.js';
import { getJson } from './safefetch.js';

// JSON-LD contexts, bundled so that RDF canonicalisation never depends on the network.
// Remote contexts are fetched only from prefixes listed in JSONLD_CONTEXT_ALLOWLIST (for example an Inji / Sunbird issuer's own context).
const require = createRequire(import.meta.url);
const cred = require('@digitalbazaar/credentials-context');
const ed2020 = require('ed25519-signature-2020-context');
const di = require('@digitalbazaar/data-integrity-context');

export const BTN_CONTEXT = { '@context': { '@protected': true, '@vocab': 'https://w3id.org/btn/vocab#', btn: 'https://w3id.org/btn/vocab#',
  IECDIACredential: 'btn:IECDIACredential', DSACredential: 'btn:DSACredential', InvoiceCredential: 'btn:InvoiceCredential', ShippingBillCredential: 'btn:ShippingBillCredential',
  CreditNoteCredential: 'btn:CreditNoteCredential', DebitNoteCredential: 'btn:DebitNoteCredential', IRMCredential: 'btn:IRMCredential', DigitalIdentityAnchor: 'btn:DigitalIdentityAnchor' } };
export const ED25519_2020_URL = ed2020.CONTEXT_URL;

const bundled = new Map([
  ...cred.contexts, ...ed2020.contexts, ...di.contexts,
]);
const allow = () => (process.env.JSONLD_CONTEXT_ALLOWLIST || '').split(',').map((x) => x.trim()).filter(Boolean);
const remote = new Map();

export async function documentLoader(url) {
  const u = String(url);
  if (u === `${config.origin}/contexts/btn/v1` || u.endsWith('/contexts/btn/v1')) return { contextUrl: null, documentUrl: u, document: BTN_CONTEXT };
  if (bundled.has(u)) return { contextUrl: null, documentUrl: u, document: bundled.get(u) };
  if (allow().some((p) => u.startsWith(p))) {
    if (!remote.has(u)) remote.set(u, await getJson(u));
    return { contextUrl: null, documentUrl: u, document: remote.get(u) };
  }
  throw new Error(`JSON-LD context ${u} is not bundled and not allowed (JSONLD_CONTEXT_ALLOWLIST)`);
}
