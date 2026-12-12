-- Wallet-to-wallet exchange: requests a wallet makes of other wallets, and issuer re-issue ("move") offers.

create table peer_requests (
  id uuid primary key,
  wallet_id uuid not null references wallets(id),
  created_by uuid not null,
  purpose text not null,
  nonce text not null,
  state text not null,
  query jsonb not null,
  retention_days int not null default 30,
  status text not null default 'pending',      -- pending | received | rejected | cancelled | deleted
  result_enc text,                              -- encrypted verification result and the details that were shared
  responder_did text,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  answered_at timestamptz
);
create index peer_requests_wallet_idx on peer_requests(wallet_id, created_at desc);

-- test-kit issuer: an offer created because a holder asked to move a credential to another wallet
alter table credential_offers add column moves_jti text;
alter table credential_offers add column new_holder text;
alter table credential_offers add column move_nonce text;
create unique index credential_offers_move_nonce on credential_offers(move_nonce) where move_nonce is not null;
