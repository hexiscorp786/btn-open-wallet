-- Quantum safety, defences against automated / AI-agent attacks, and the plugin layer for web apps.

-- post-quantum companion signatures (ML-DSA-65) on BTN's own signed objects
alter table consents add column receipt_pq jsonb;
alter table btn_events add column pq jsonb;
alter table registry_events add column pq jsonb;
-- post-quantum anchor for every issued credential (any format): ML-DSA-65 over a hash of the credential
alter table issued_credentials add column pq_anchor jsonb;

-- registry checkpoints: the head of the hash chain, signed with ML-DSA-65 and SLH-DSA (hash-based)
create table registry_checkpoints (
  seq bigserial primary key,
  upto_seq bigint not null,
  head_hash text not null,
  event_count bigint not null,
  statement jsonb not null,
  sig_mldsa jsonb not null,
  sig_slh jsonb not null,
  created_at timestamptz not null default now()
);

-- passkeys (WebAuthn): phishing-resistant sign-in and "a real person approved this" for sensitive actions
create table passkeys (
  id text primary key,                      -- credential id (base64url)
  user_id uuid not null references users(id) on delete cascade,
  public_key text not null,                 -- COSE public key (base64url)
  counter bigint not null default 0,
  transports jsonb,
  name text,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);
create index passkeys_user on passkeys(user_id);
create table webauthn_challenges (
  id uuid primary key,
  user_id uuid not null references users(id) on delete cascade,
  kind text not null,                       -- register | step_up
  challenge text not null,
  expires_at timestamptz not null
);
create table step_ups (
  user_id uuid primary key references users(id) on delete cascade,
  at timestamptz not null,
  method text not null
);

-- connected apps and AI agents: scoped tokens, allowed origins, rate limits, human approval for sensitive actions
create table apps (
  id uuid primary key,
  wallet_id uuid not null references wallets(id) on delete cascade,
  kind text not null,                       -- web_app | agent
  name text not null,
  origins jsonb not null default '[]',
  scopes jsonb not null default '[]',
  token_hash text not null unique,
  webhook_url text,
  rate_per_min int not null default 30,
  require_human boolean not null default true,
  created_by uuid references users(id),
  created_at timestamptz not null default now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz
);
create index apps_wallet on apps(wallet_id);
create table app_approvals (
  id uuid primary key,
  app_id uuid not null references apps(id) on delete cascade,
  wallet_id uuid not null references wallets(id) on delete cascade,
  action text not null,
  summary text not null,
  payload jsonb not null,
  status text not null default 'pending',   -- pending | approved | rejected | expired | failed
  result jsonb,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  decided_at timestamptz,
  decided_by uuid references users(id)
);
create index app_approvals_wallet on app_approvals(wallet_id, status);
create table app_calls (
  id bigserial primary key,
  app_id uuid not null references apps(id) on delete cascade,
  at timestamptz not null default now(),
  action text not null,
  ok boolean not null
);
create index app_calls_app on app_calls(app_id, at);
create table webhook_deliveries (
  id uuid primary key,
  app_id uuid not null references apps(id) on delete cascade,
  event text not null,
  body jsonb not null,
  status text not null default 'pending',
  attempts int not null default 0,
  last_error text,
  created_at timestamptz not null default now(),
  delivered_at timestamptz
);

-- random status list positions: never two credentials on one position
create unique index if not exists issued_status_unique on issued_credentials(issuer_id, status_index);
