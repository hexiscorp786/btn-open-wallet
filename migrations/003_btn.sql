-- BTN Open Wallet: consent model v2, holder-created proofs, BTN event outbox, reference BTN registry.

-- ---------- consent model v2 ----------
-- consent_type: one_time | time_bound | standing
alter table consents add column consent_type text not null default 'one_time';
alter table consents add column purpose_code text;
alter table consents add column valid_from timestamptz;
alter table consents add column max_uses int;
alter table consents add column use_count int not null default 0;
alter table consents add column last_used_at timestamptz;
alter table consents add column retention_days int;
alter table consents add column third_party boolean not null default false;
alter table consents add column cross_border boolean not null default false;
alter table consents add column legal_basis text;
alter table consents add column data_categories jsonb not null default '[]';
alter table consents add column scope jsonb;            -- standing consent: {credentials:[{type, claims:[...]}]}
alter table consents add column grantor_member_id uuid;  -- the person who gave it
alter table consents add column grantor_did text;
alter table consents add column channel text not null default 'request'; -- request | proof_link | standing_auto
alter table consents add column receipt_jwt text;
alter table consents add column receipt_hash text;
alter table consents add column parent_id uuid;          -- a standing-consent use points at its standing consent
create index consents_verifier_idx on consents(wallet_id, verifier_id, status);

-- Usage log of a consent (every time a standing permission is relied on).
create table consent_uses (
  id bigserial primary key,
  consent_id uuid not null references consents(id),
  used_at timestamptz not null default now(),
  channel text not null,
  detail jsonb not null default '{}'
);

-- Requests that a verifier pushed to the wallet's inbox (instead of sending a link to a person).
create table inbox_requests (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  verifier_did text not null,
  verifier_name text,
  purpose text,
  request_uri text not null,
  status text not null default 'pending',   -- pending | answered_auto | answered | declined | expired | failed
  consent_id uuid,
  note text,
  received_at timestamptz not null default now(),
  expires_at timestamptz,
  closed_at timestamptz
);
create index inbox_idx on inbox_requests(wallet_id, received_at desc);

-- ---------- holder-created proofs (Verifiable Presentations made by the holder) ----------
create table proofs (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  created_by uuid not null,
  audience text not null,           -- a DID, or 'anyone'
  audience_name text,
  purpose text not null,
  nonce text not null,
  access_hash text not null,        -- hash of the secret in the link
  vp_enc text not null,             -- encrypted { vp_token, consent receipt }
  summary jsonb not null default '{}',
  consent_id uuid,
  max_views int,
  views int not null default 0,
  status text not null default 'active',     -- active | revoked | expired
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);
create index proofs_idx on proofs(wallet_id, created_at desc);

-- ---------- BTN event outbox (each actor's signed events, before and after delivery) ----------
create table btn_events (
  id uuid primary key,
  seq bigserial,
  wallet_id uuid,
  actor_did text not null,
  event_type text not null,
  category text not null,
  subject_ref text,
  doc_key text,
  credential_ref text,
  consent_ref text,
  occurred_at timestamptz not null default now(),
  payload jsonb not null,
  jws text not null,
  prev_hash text not null,
  hash text not null,
  delivery text not null default 'pending',  -- pending | delivered | failed | disabled
  attempts int not null default 0,
  last_error text,
  delivered_at timestamptz,
  receipt jsonb
);
create index btn_events_wallet_idx on btn_events(wallet_id, seq desc);
create index btn_events_delivery_idx on btn_events(delivery, attempts);
create index btn_events_actor_idx on btn_events(actor_did, seq desc);

-- ---------- reference BTN registry (the shared registry other systems post to) ----------
create table registry_events (
  seq bigserial primary key,
  event_id text not null unique,
  event_type text not null,
  category text not null,
  actor_did text not null,
  subject_ref text,
  doc_key text,
  credential_ref text,
  consent_ref text,
  occurred_at timestamptz not null,
  received_at timestamptz not null default now(),
  payload jsonb not null,
  jws text not null,
  prev_hash text not null,
  hash text not null
);
create index registry_doc_idx on registry_events(doc_key, seq);
create index registry_cred_idx on registry_events(credential_ref, seq);
create index registry_subject_idx on registry_events(subject_ref, seq);
create index registry_consent_idx on registry_events(consent_ref, seq);

-- Consent Registry: the current state of every registered consent artefact.
create table registry_consents (
  consent_id text primary key,
  grantor_did text not null,
  entity_did text,
  verifier_did text not null,
  consent_type text not null,
  purpose_code text,
  receipt_hash text not null,
  valid_from timestamptz,
  valid_until timestamptz,
  max_uses int,
  use_count int not null default 0,
  status text not null,       -- active | revoked | expired | exhausted
  updated_at timestamptz not null default now(),
  last_event_seq bigint
);

-- Document state (Hash Verification Lake style): one row per document key, e.g. an invoice.
create table registry_documents (
  doc_key text primary key,
  doc_type text,
  first_seen timestamptz not null default now(),
  financing_state text not null default 'none',  -- none | locked | financed | closed
  financed_by text,
  financing_ref text,
  updated_at timestamptz not null default now(),
  last_event_seq bigint
);
