import { db } from '../db.js';
import { createIssuer } from './issuer.js';
import { createVerifier } from './verifier.js';
import { createUser, createWallet, addMember } from './accounts.js';

export const DEMO = {
  password: process.env.DEMO_PASSWORD || 'DemoPass#2026',
  owner: 'exporter@demo.example',
  signer: 'signer@demo.example',
  iec: 'DEMO123456',
};

// Rehearsal data: four issuers (DGFT, DSA authority, e-invoice source, Customs), one bank-side
// issuer of payment records, one verifier ("Demo Bank") and a demo exporter with one signer.
// Switched off by default in production (SEED_DEMO=false).
export async function seedDemo() {
  const have = async (slug) => db.one('select 1 as x from issuers where slug=$1', [slug]);
  const defs = [
    ['dgft', 'DGFT (test issuer)', 'Issues the IEC DIA', ['IECDIACredential']],
    ['dsa-authority', 'DSA Authority (test issuer)', 'Issues signing authorisations. The real issuer is still to be identified.', ['DSACredential']],
    ['gstn', 'GSTN e-Invoice (test issuer)', 'Source of truth for invoices, credit notes and debit notes', ['InvoiceCredential', 'CreditNoteCredential', 'DebitNoteCredential']],
    ['icegate', 'CBIC / ICEGATE (test issuer)', 'Issues Shipping Bill credentials at each Customs stage', ['ShippingBillCredential']],
    ['ad-bank', 'Authorised Dealer Bank (test issuer)', 'Issues payment records (IRM)', ['IRMCredential']],
  ];
  for (const [slug, name, description, trustFor] of defs) if (!(await have(slug))) await createIssuer({ slug, name, description, trustFor }, 'demo-seed');
  if (!(await db.one("select 1 as x from verifiers where slug='demo-bank'"))) await createVerifier({ slug: 'demo-bank', name: 'Demo Bank (financing interface)' }, 'demo-seed');

  if (!(await db.one('select 1 as x from users where email=$1', [DEMO.owner]))) {
    const owner = await createUser({ email: DEMO.owner, name: 'Demo Exporter', password: DEMO.password });
    const wallet = await createWallet(owner, { name: 'Demo Exports Pvt Ltd', iec: DEMO.iec });
    await addMember(wallet.id, owner, { email: DEMO.signer, name: 'Demo Signer', password: DEMO.password, role: 'signer', designation: 'Finance Manager' });
    console.log(`Demo accounts ready: ${DEMO.owner} and ${DEMO.signer} (password in DEMO_PASSWORD, default shown in README)`);
  }
}
