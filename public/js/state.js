export const S = { user: null, config: {}, wallets: [], walletId: localStorage.getItem('el_wallet') || null };
export const wallet = () => S.wallets.find((w) => w.id === S.walletId) || S.wallets[0] || null;
export const setWallet = (id) => { S.walletId = id; localStorage.setItem('el_wallet', id); };
export const TYPE_LABEL = { IECDIACredential: 'IEC DIA', DSACredential: 'DSA', InvoiceCredential: 'Invoice VC', ShippingBillCredential: 'Shipping Bill VC', CreditNoteCredential: 'Credit note', DebitNoteCredential: 'Debit note', IRMCredential: 'IRM',
  EBWOIDCredential: 'EBWOID', EInvoiceAttestation: 'eInvoice attestation', PaymentTermsAttestation: 'Payment terms', CompanyInfoAttestation: 'Company info', VATIDAttestation: 'VAT ID', AuthorisedSignatoriesAttestation: 'Authorised signatories',
  BankAccountAttestation: 'Bank account (IBAN)', UBOAttestation: 'Beneficial owners', OwnershipAttestation: 'Ownership', ControlAttestation: 'Control', ESGCertificateAttestation: 'ESG certificate', ApprovedSupplierAttestation: 'Approved supplier',
  AuthorizedServiceProviderAttestation: 'Authorised service provider', DUNSAttestation: 'D-U-N-S', SiteAttestation: 'Business site' };
export const typeLabel = (t) => TYPE_LABEL[t] || t;
