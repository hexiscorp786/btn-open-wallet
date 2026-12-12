-- BTN Open Wallet: initial schema

create table users (
  id uuid primary key,
  email text not null unique,
  name text not null,
  password_hash text not null,
  role text not null default 'user',          -- 'admin' (platform) | 'user'
  token_version int not null default 0,
  failed_logins int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);

-- A wallet belongs to one entity (an exporter). It has its own DID.
create table wallets (
  id uuid primary key,
  name text not null,
  iec text,
  did text not null unique,
  created_at timestamptz not null default now()
);

-- People who act for the entity. Each signer has a sub-DID under the wallet DID.
create table wallet_members (
  wallet_id uuid not null references wallets(id),
  user_id uuid not null references users(id),
  role text not null,                          -- 'owner' | 'signer' | 'viewer'
  sub_did text,
  designation text,
  created_at timestamptz not null default now(),
  primary key (wallet_id, user_id)
);

-- Private keys are stored encrypted (AES-256-GCM, key derived from MASTER_KEY).
create table keys (
  did_url text primary key,
  owner_type text not null,                    -- wallet | member | issuer | verifier
  owner_id text not null,
  alg text not null default 'Ed25519',
  public_jwk jsonb not null,
  private_enc text not null,
  created_at timestamptz not null default now()
);

-- Which issuers the ecosystem trusts, for which credential types.
create table trust_registry (
  id uuid primary key,
  issuer_did text not null,
  issuer_name text not null,
  credential_type text not null,
  status text not null default 'active',       -- active | suspended | revoked
  note text,
  created_at timestamptz not null default now(),
  unique (issuer_did, credential_type)
);

-- Credential types and their schemas. A new type is added here, not in code.
create table credential_types (
  type text primary key,
  display_name text not null,
  description text not null default '',
  subject_schema json not null,
  sd_claims json not null default '[]',       -- claims the holder may disclose selectively
  refs json not null default '{}',            -- link keys: name -> path in the claims
  holder_kind text not null default 'entity',  -- entity | signer
  versioned boolean not null default false,
  default_validity_days int not null default 365,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

-- ---------- wallet side ----------
create table credentials (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  holder_did_url text not null,
  holder_member_id uuid,
  type text not null,
  issuer_did text not null,
  jti text not null,
  format text not null default 'vc+sd-jwt',
  raw_enc text not null,
  claims_enc text not null,
  status text not null default 'valid',        -- valid | expired | revoked | suspended | superseded | untrusted | invalid
  is_current boolean not null default true,
  version int not null default 1,
  supersedes_jti text,
  superseded_by uuid,
  valid_from timestamptz,
  valid_until timestamptz,
  last_checked_at timestamptz,
  status_detail jsonb not null default '{}',
  source text not null default 'issuance',     -- issuance | import
  created_at timestamptz not null default now(),
  unique (wallet_id, jti)
);
create index credentials_wallet_idx on credentials(wallet_id, type);

create table credential_refs (
  credential_id uuid not null references credentials(id) on delete cascade,
  ref_key text not null,
  ref_value text not null
);
create index credential_refs_idx on credential_refs(ref_key, ref_value);
create index credential_refs_cred_idx on credential_refs(credential_id);

create table status_checks (
  id uuid primary key,
  credential_id uuid not null references credentials(id) on delete cascade,
  checked_at timestamptz not null default now(),
  result text not null,
  detail jsonb not null default '{}'
);
create index status_checks_idx on status_checks(credential_id, checked_at desc);

create table notifications (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  credential_id uuid,
  kind text not null,
  message text not null,
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index notifications_idx on notifications(wallet_id, created_at desc);

-- A consent is the exporter's recorded permission for one verifier, for one purpose.
create table consents (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  actor_user_id uuid not null,
  verifier_id text not null,
  verifier_name text not null,
  purpose text not null,
  credential_ids jsonb not null default '[]',
  disclosed jsonb not null default '{}',
  nonce text,
  response_uri text,
  notify_url text,
  allow_updates boolean not null default false,
  status text not null default 'granted',      -- granted | declined | revoked | expired | failed
  response_status int,
  created_at timestamptz not null default now(),
  expires_at timestamptz,
  revoked_at timestamptz
);
create index consents_idx on consents(wallet_id, created_at desc);

-- Tamper-evident log: every row stores the hash of the one before it.
create table audit_log (
  id bigserial primary key,
  ts timestamptz not null default now(),
  wallet_id uuid,
  actor text,
  action text not null,
  target text,
  detail jsonb not null default '{}',
  prev_hash text not null,
  hash text not null
);
create index audit_wallet_idx on audit_log(wallet_id, ts desc);

-- ---------- issuer test kit ----------
create table issuers (
  id uuid primary key,
  slug text not null unique,
  name text not null,
  description text not null default '',
  did text not null unique,
  created_at timestamptz not null default now()
);

create table status_lists (
  id uuid primary key,
  issuer_id uuid not null references issuers(id),
  purpose text not null,                       -- revocation | suspension
  bits text not null,                          -- base64 bitstring
  next_index int not null default 0,
  updated_at timestamptz not null default now(),
  unique (issuer_id, purpose)
);

create table issued_credentials (
  id uuid primary key,
  issuer_id uuid not null references issuers(id),
  jti text not null unique,
  type text not null,
  subject_did text,
  claims jsonb not null,
  status_index int not null,
  status text not null default 'active',       -- active | suspended | revoked | superseded
  reason text,
  supersedes_jti text,
  superseded_by_jti text,
  refs jsonb not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index issued_idx on issued_credentials(issuer_id, created_at desc);

create table credential_offers (
  id uuid primary key,
  issuer_id uuid not null references issuers(id),
  type text not null,
  claims jsonb not null,
  supersedes_jti text,
  code_hash text not null unique,
  expires_at timestamptz not null,
  redeemed_at timestamptz,
  created_at timestamptz not null default now()
);

create table issuance_sessions (
  id uuid primary key,
  offer_id uuid not null references credential_offers(id),
  token_hash text not null unique,
  c_nonce text not null,
  expires_at timestamptz not null
);

-- ---------- verifier test kit ----------
create table verifiers (
  id uuid primary key,
  slug text not null unique,
  name text not null,
  did text not null unique,
  created_at timestamptz not null default now()
);

create table verifier_requests (
  id uuid primary key,
  verifier_id uuid not null references verifiers(id),
  purpose text not null,
  nonce text not null,
  state text not null,
  query jsonb not null,
  status text not null default 'pending',      -- pending | verified | rejected | expired
  result jsonb,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

-- Duplicate-financing guard for the test kit: one invoice, one financing decision.
create table financing_events (
  invoice_key text primary key,             -- "IEC|invoiceNumber"
  verifier_id uuid not null,
  request_id uuid not null,
  decision text not null,
  created_at timestamptz not null default now()
);
