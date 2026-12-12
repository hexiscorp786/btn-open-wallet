-- Open protocols: more credential formats, full OpenID4VCI / OpenID4VP, X.509, federation, UNTP.

create table x509_store (
  name text primary key,
  cert_der text not null,
  private_enc text,
  created_at timestamptz not null default now()
);

-- formats on both sides
alter table credentials add column batch_enc jsonb not null default '[]';   -- extra copies from batch issuance (unlinkable use)
alter table credentials add column batch_used int not null default 0;
alter table credentials add column notification_id text;
alter table credentials add column issuer_base text;
alter table issued_credentials add column format text not null default 'vc+sd-jwt';
alter table issued_credentials add column copies int not null default 1;
alter table issued_credentials add column notification_id text;
alter table issued_credentials add column notified text;

-- OpenID4VCI: offer options
alter table credential_offers add column formats jsonb not null default '["vc+sd-jwt"]';
alter table credential_offers add column tx_code_hash text;
alter table credential_offers add column issuer_state text unique;
alter table credential_offers add column deferred_seconds int;

-- OpenID4VCI: authorization code flow (PAR + PKCE), DPoP, nonce endpoint, deferred issuance
create table oauth_par (
  request_uri text primary key,
  issuer_id uuid not null references issuers(id),
  client_id text not null,
  params jsonb not null,
  client_attested boolean not null default false,
  expires_at timestamptz not null,
  used_at timestamptz
);
create table oauth_codes (
  code_hash text primary key,
  issuer_id uuid not null references issuers(id),
  offer_id uuid not null references credential_offers(id),
  client_id text not null,
  redirect_uri text not null,
  code_challenge text not null,
  client_attested boolean not null default false,
  expires_at timestamptz not null,
  used_at timestamptz
);
alter table issuance_sessions add column dpop_jkt text;
alter table issuance_sessions add column client_id text;
alter table issuance_sessions add column client_attested boolean not null default false;
create table oauth_nonces (
  nonce text primary key,
  issuer_id uuid not null,
  expires_at timestamptz not null
);
create table dpop_jtis (
  jti text primary key,
  seen_at timestamptz not null default now()
);
create table deferred_issuance (
  transaction_id text primary key,
  issuer_id uuid not null references issuers(id),
  session_id uuid not null,
  request jsonb not null,
  ready_at timestamptz not null,
  done_at timestamptz,
  created_at timestamptz not null default now()
);
-- wallet side: credentials still being prepared by the issuer
create table pending_credentials (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  actor_user_id uuid,
  holder_member_id uuid,
  issuer_base text not null,
  deferred_endpoint text not null,
  transaction_id text not null,
  access_token_enc text not null,
  dpop_key_enc text,
  format text not null,
  type text,
  holder_did_url text not null,
  status text not null default 'waiting',  -- waiting | received | failed
  note text,
  next_try_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

-- OpenID4VP: response encryption, client id prefix, transaction data, legacy PE, SIOP
alter table verifier_requests add column options jsonb not null default '{}';
alter table verifier_requests add column enc_key_enc text;
alter table verifier_requests add column wallet_nonce text;

-- UNTP: public documents (Digital Identity Anchors, Digital Traceability Events) resolvable by identifier
create table untp_documents (
  id uuid primary key,
  kind text not null,          -- dia | dte
  subject_key text not null,   -- e.g. iec:<IEC>
  issuer_did text not null,
  doc jsonb not null,
  created_at timestamptz not null default now()
);
create index untp_subject_idx on untp_documents(subject_key, created_at desc);
