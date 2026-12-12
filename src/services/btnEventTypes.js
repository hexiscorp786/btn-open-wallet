// ----------------------------------------------------------------------------
// BTN event vocabulary (BTNTradeEvent). One catalogue, used by the wallet, the
// issuer and verifier test kits, and the reference BTN registry.
//
// Every event is signed by the actor that caused it and carries POINTERS and
// HASHES only (credential id, document key, consent id), never the personal or
// commercial details themselves. Anyone holding the credential can match it.
// ----------------------------------------------------------------------------

export const CATEGORIES = {
  credential: 'Credential lifecycle (in a wallet)',
  issuance: 'Issuance and status (by the issuer)',
  document: 'Trade document events (invoice, shipping bill, notes, payment)',
  authority: 'Signing authority (DSA)',
  consent: 'Consent (Consent Registry)',
  presentation: 'Sharing and verification',
  exchange: 'Wallet to wallet',
  financing: 'Trade finance (duplicate-financing guard)',
};

// emittedBy: who may sign it. data: the only extra fields allowed (all non-personal).
const T = (type, category, emittedBy, description, data = []) => ({ type, category, emittedBy, description, data });

export const EVENT_TYPES = [
  // ---------------------------------------------------------------- wallet: credential lifecycle
  T('CREDENTIAL_RECEIVED', 'credential', ['wallet'], 'A credential was collected from its issuer and stored in the wallet.', ['credentialType', 'issuer', 'version', 'status']),
  T('CREDENTIAL_VERSION_RECEIVED', 'credential', ['wallet'], 'A newer version of a versioned credential (e.g. corrected invoice) was stored; the earlier one is now replaced.', ['credentialType', 'issuer', 'version', 'supersedesRef']),
  T('CREDENTIAL_IMPORTED', 'credential', ['wallet'], 'A credential obtained outside an offer was imported (it must be bound to a key in this wallet).', ['credentialType', 'issuer']),
  T('CREDENTIAL_STATUS_CHANGED', 'credential', ['wallet'], 'The wallet detected a status change (revoked, suspended, expired, replaced, valid again).', ['credentialType', 'from', 'to']),
  T('CREDENTIAL_REMOVED', 'credential', ['wallet'], 'The holder removed the credential from the wallet. The issuer keeps its own record.', ['credentialType']),
  T('CREDENTIAL_MOVE_REQUESTED', 'credential', ['wallet'], 'The holder asked the issuer to re-issue the credential to another wallet.', ['credentialType', 'newHolderNamed']),

  // ---------------------------------------------------------------- issuer: generic lifecycle
  T('CREDENTIAL_ISSUED', 'issuance', ['issuer'], 'Issuer issued a credential of a type without a more specific event.', ['credentialType', 'version']),
  T('CREDENTIAL_REVOKED', 'issuance', ['issuer'], 'Issuer revoked a credential (status list bit set).', ['credentialType', 'reason']),
  T('CREDENTIAL_SUSPENDED', 'issuance', ['issuer'], 'Issuer suspended a credential.', ['credentialType']),
  T('CREDENTIAL_REINSTATED', 'issuance', ['issuer'], 'Issuer lifted a suspension.', ['credentialType']),
  T('CREDENTIAL_SUPERSEDED', 'issuance', ['issuer'], 'Issuer replaced a credential with a newer version.', ['credentialType', 'supersededByRef']),
  T('CREDENTIAL_REISSUED', 'issuance', ['issuer'], 'Issuer re-issued a credential to another wallet; the old one is revoked ("moved").', ['credentialType', 'previousRef']),

  // ---------------------------------------------------------------- issuer: document-specific
  T('IEC_DIA_ISSUED', 'document', ['issuer'], 'DGFT issued the IEC Digital Identity Attestation to the exporter wallet.', ['iecStatus']),
  T('INVOICE_ISSUED', 'document', ['issuer'], 'Invoice VC issued (version 1).', ['version', 'currency', 'valueBand']),
  T('INVOICE_AMENDED', 'document', ['issuer'], 'A corrected invoice was issued as a new version; the earlier version is superseded.', ['version', 'supersedesRef', 'currency', 'valueBand']),
  T('CREDIT_NOTE_ISSUED', 'document', ['issuer'], 'Credit note issued against an invoice (reduces the derived net value).', ['currency', 'valueBand']),
  T('DEBIT_NOTE_ISSUED', 'document', ['issuer'], 'Debit note issued against an invoice (increases the derived net value).', ['currency', 'valueBand']),
  T('SHIPPING_BILL_ISSUED', 'document', ['issuer'], 'Customs issued a Shipping Bill VC; stage tells how far export has progressed.', ['stage', 'version', 'invoiceCount']),
  T('PAYMENT_RECEIVED', 'document', ['issuer'], 'Inward remittance (IRM) credential issued by the bank; points at the invoice(s) it pays.', ['currency', 'valueBand']),
  T('DSA_GRANTED', 'authority', ['issuer'], 'A Document Signing Authorisation was issued to a named signer of the entity.', ['scope', 'hasLimit']),

  // ---------------------------------------------------------------- authority in use
  T('SIGNED_UNDER_DSA', 'authority', ['wallet'], 'A presentation was signed by a delegate under a DSA (who signed, under which DSA).', ['dsaRef', 'delegateDid']),

  // ---------------------------------------------------------------- consent registry
  T('CONSENT_GRANTED', 'consent', ['wallet'], 'The holder gave consent. Carries the hash of the signed consent receipt and its terms.', ['verifier', 'consentType', 'purposeCode', 'validFrom', 'validUntil', 'maxUses', 'retentionDays', 'thirdParty', 'crossBorder', 'updates', 'receiptHash', 'credentialTypes', 'channel']),
  T('CONSENT_DECLINED', 'consent', ['wallet'], 'The holder declined a request. Nothing was shared.', ['purposeCode']),
  T('CONSENT_USED', 'consent', ['wallet'], 'A standing consent was relied on to answer a request automatically.', ['useCount', 'maxUses']),
  T('CONSENT_REVOKED', 'consent', ['wallet'], 'The holder withdrew consent. The verifier must stop relying on it.', ['consentType']),
  T('CONSENT_EXPIRED', 'consent', ['wallet'], 'The consent period ended.', ['consentType']),
  T('CONSENT_EXHAUSTED', 'consent', ['wallet'], 'A standing consent reached its maximum number of uses.', ['maxUses']),

  // ---------------------------------------------------------------- sharing and verification
  T('PRESENTATION_SHARED', 'presentation', ['wallet'], 'The wallet sent a presentation (VP) to a verifier under a consent.', ['credentialTypes', 'claimCount', 'verifierStatus', 'channel']),
  T('PROOF_CREATED', 'presentation', ['wallet'], 'The holder created a proof link (a presentation made by the holder, not requested).', ['credentialTypes', 'claimCount', 'audienceKind', 'expiresAt']),
  T('PROOF_OPENED', 'presentation', ['wallet'], 'A proof link was opened.', ['views']),
  T('PROOF_REVOKED', 'presentation', ['wallet'], 'The holder withdrew a proof link.', []),
  T('UPDATE_NOTICE_SENT', 'presentation', ['wallet'], 'The wallet told a verifier about a later change, because the consent allowed updates.', ['event', 'to']),
  T('PRESENTATION_VERIFIED', 'presentation', ['verifier'], 'A verifier received and verified a presentation (all checks passed).', ['credentialTypes', 'consentType']),
  T('PRESENTATION_REJECTED', 'presentation', ['verifier'], 'A verifier received a presentation that failed its checks.', ['credentialTypes', 'failedChecks']),

  // ---------------------------------------------------------------- wallet to wallet
  T('PEER_REQUEST_CREATED', 'exchange', ['wallet'], 'A wallet asked another wallet for credentials.', ['credentialTypes']),
  T('PEER_PRESENTATION_RECEIVED', 'exchange', ['wallet'], 'A wallet received and verified another wallet\'s answer.', ['accepted', 'credentialTypes']),
  T('AUTOMATION_RULE_SET', 'exchange', ['wallet'], 'The owner set a rule to receive or share a credential type with a named business automatically.', ['direction', 'credentialType', 'credentialTypes', 'counterparty']),
  T('OFFER_AUTO_ACCEPTED', 'exchange', ['wallet'], 'A credential pushed to the wallet\'s offer endpoint was accepted under an owner rule.', ['issuer', 'credentialTypes']),
  T('DIRECTORY_ENTRY_PUBLISHED', 'exchange', ['wallet'], 'The wallet listed a proven business identifier in the BTN Directory.', ['scheme', 'visibility']),
  T('DIRECTORY_ENTRY_REMOVED', 'exchange', ['wallet'], 'The wallet removed an identifier from the BTN Directory.', ['scheme']),
  T('DOCUMENT_DELIVERY_SENT', 'exchange', ['wallet'], 'A business document was sent to another wallet by registered delivery. Carries the document hash only.', ['docHash', 'to', 'mediaType']),
  T('DOCUMENT_DELIVERY_RECEIVED', 'exchange', ['wallet'], 'A business document arrived by registered delivery and evidence of receipt was signed.', ['docHash', 'from']),
  T('DOCUMENT_DELIVERY_ACCEPTED', 'exchange', ['wallet'], 'The recipient accepted a delivered document (signed acceptance evidence).', ['docHash']),
  T('DOCUMENT_DELIVERY_REJECTED', 'exchange', ['wallet'], 'The recipient rejected a delivered document (signed rejection evidence).', ['docHash', 'reason']),

  // ---------------------------------------------------------------- trade finance
  T('FINANCING_REQUESTED', 'financing', ['verifier'], 'A financier puts a lock on an invoice while it is assessed. A second financier is told it is locked.', ['product']),
  T('FINANCING_DUPLICATE_BLOCKED', 'financing', ['verifier'], 'A financier found the invoice already locked or financed elsewhere and stopped.', []),
  T('INVOICE_FINANCED', 'financing', ['verifier'], 'Financing sanctioned against the invoice.', ['product']),
  T('FINANCING_DECLINED', 'financing', ['verifier'], 'Financier declined; the lock is released.', []),
  T('FINANCE_DISBURSED', 'financing', ['verifier'], 'Funds disbursed against the invoice.', []),
  T('FINANCE_REPAID', 'financing', ['verifier'], 'Financing repaid.', []),
  T('FINANCING_CLOSED', 'financing', ['verifier'], 'Financing closed; the invoice is released.', []),
];

export const EVENT_INDEX = Object.fromEntries(EVENT_TYPES.map((e) => [e.type, e]));

// Which specific event an issuer emits for a newly issued credential.
export function issuanceEventType(type, claims) {
  switch (type) {
    case 'IECDIACredential': return 'IEC_DIA_ISSUED';
    case 'InvoiceCredential': return Number(claims.version || 1) > 1 || claims.supersedes ? 'INVOICE_AMENDED' : 'INVOICE_ISSUED';
    case 'CreditNoteCredential': return 'CREDIT_NOTE_ISSUED';
    case 'DebitNoteCredential': return 'DEBIT_NOTE_ISSUED';
    case 'ShippingBillCredential': return 'SHIPPING_BILL_ISSUED';
    case 'IRMCredential': return 'PAYMENT_RECEIVED';
    case 'DSACredential': return 'DSA_GRANTED';
    default: return 'CREDENTIAL_ISSUED';
  }
}

// Values are shown as a band, not the exact amount, so the registry learns scale but not the figure.
export function valueBand(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return undefined;
  if (n < 1e4) return '<10K';
  if (n < 1e5) return '10K-100K';
  if (n < 1e6) return '100K-1M';
  if (n < 1e7) return '1M-10M';
  return '>10M';
}
