-- BTN Open Wallet: what we borrowed from the WE BUILD consortium (EU Large Scale Pilot for business wallets).

-- ---------- credential types from other ecosystems keep their own vct ----------
alter table credential_types add column vct text;                         -- null = urn:btn:vct:<type>
alter table credential_types add column ecosystem text not null default 'btn'; -- btn | webuild | custom
alter table credential_types add column legal_category text;              -- QEAA | PUB-EAA | EAA | non-qualified-EAA
alter table credential_types add column rulebook_url text;
alter table credential_types add column self_issuable boolean not null default false; -- the business may vouch for this itself
create unique index credential_types_vct on credential_types(vct) where vct is not null;

-- ---------- machine-to-machine credential offers pushed to a wallet (WE BUILD ADR: credential offer endpoint) ----------
create table wallet_endpoints (
  wallet_id uuid primary key references wallets(id),
  accept_offers boolean not null default true,
  offer_secret_hash text,                                  -- optional anti-spam secret a sender must present
  updated_at timestamptz not null default now()
);
create table offer_inbox (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  credential_issuer text not null,
  issuer_did text,
  issuer_name text,
  types jsonb not null default '[]',
  offer_enc text not null,
  sender text,
  status text not null default 'pending',                  -- pending | accepted_auto | accepted | declined | failed | expired
  credential_id uuid,
  note text,
  received_at timestamptz not null default now(),
  closed_at timestamptz
);
create index offer_inbox_wallet on offer_inbox(wallet_id, received_at desc);
-- Owner's rules: "accept credential type T from issuer I automatically" (WE BUILD ADR: EAA exchange automation).
-- Rules for SHARING automatically are standing permissions (consents with channel 'automation_rule').
create table offer_rules (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  issuer text not null,                                    -- credential_issuer URL or issuer DID
  credential_type text not null,
  created_by uuid not null,
  uses int not null default 0,
  active boolean not null default true,
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  unique (wallet_id, issuer, credential_type)
);

-- ---------- BTN Digital Directory: business identifier -> wallet endpoints (WE BUILD EDD) ----------
create table directory_entries (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  scheme text not null,                                    -- IEC | GSTIN | LEI | EUID | DUNS
  identifier text not null,
  visibility text not null default 'partners',             -- public | partners
  allow jsonb not null default '[]',                       -- DIDs allowed to look it up (partners)
  proof_credential_id uuid,                                -- the credential that proves the wallet owns the identifier
  proof_type text,
  created_at timestamptz not null default now(),
  unique (scheme, identifier)
);
create table directory_lookups (
  id uuid primary key,
  entry_id uuid,
  requester text,
  ok boolean not null,
  at timestamptz not null default now()
);
create index directory_lookups_req on directory_lookups(requester, at desc);

-- ---------- relying party registration certificates (ETSI TS 119 475, rc-wrp+jwt) ----------
create table rp_registrations (
  id uuid primary key,
  client_id text not null,                                 -- the verifier's DID / client_id
  verifier_id uuid,
  name text not null,
  legal_name text,
  identifier text,
  country text,
  entitlements jsonb not null default '[]',
  purpose text not null default '',
  credentials jsonb not null default '[]',                 -- [{format, meta:{vct_values}, claim:[{path}]}]
  cert text not null,
  status text not null default 'active',                   -- active | revoked
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index rp_registrations_client on rp_registrations(client_id, status);

-- ---------- registered delivery of business documents between wallets (ETSI EN 319 522 evidence) ----------
create table deliveries (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  direction text not null,                                 -- out | in
  peer_did text not null,
  peer_name text,
  peer_delivery_id text,
  callback text,
  subject text not null default '',
  filename text not null,
  media_type text not null,
  size int not null,
  doc_hash text not null,                                  -- sha256:<hex> of the exact bytes
  doc_enc text,
  attestation_jti text,                                    -- optional: the attestation (for example eInvoice) this document belongs to
  status text not null,                                    -- out: sent | delivered | accepted | rejected | failed;  in: received | accepted | rejected
  evidence jsonb not null default '[]',                    -- signed ERDS evidence, newest last
  attestation_vp_enc text,                                 -- in: the sender's attestation (e.g. eInvoice) presented to us
  attestation_check jsonb,                                 -- in: what verifying it (and IR-EI rules) found
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index deliveries_wallet on deliveries(wallet_id, created_at desc);
