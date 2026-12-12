# Deployment

The wallet is **one web service** plus a PostgreSQL database. The same service is the website (the screens at `/`), the API (`/api`) and the public standards endpoints (`/wallets/…`, `/issuers/…`, `/verifier/…`). It can be installed on a phone or desktop like an app (it has a web app manifest).

## Choose

| Where | Effort | Good for |
|---|---|---|
| **Render** (included `render.yaml`) | Lowest: no terminal | Pilots, demos |
| **Docker** anywhere (`Dockerfile`, `docker-compose.yml`) | Low | Own servers, government cloud, Azure/AWS/GCP container services |
| **Any Node 20+ host** (`npm start`) | Low | Railway, Fly.io, Heroku-style hosts, a VM |
| **Kubernetes** | Medium | Use the Dockerfile; one replica until the status job is made multi-instance |

## Required settings (production)

| Variable | What |
|---|---|
| `NODE_ENV=production` | Turns on strict defaults |
| `MASTER_KEY` | 32+ random characters. Protects keys and stored credentials. **Back it up; it cannot be recovered** |
| `DATABASE_URL` | PostgreSQL 14+ connection string (`DATABASE_SSL=true` if the host requires TLS) |
| `PUBLIC_URL` | The final public https address, e.g. `https://wallet.example.gov.in` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | First administrator |

All other settings are in `.env.example`.

## IMPORTANT: the address is part of every identity

`did:web` identities are built from `PUBLIC_URL`. A wallet created at `https://a.example` has the identity `did:web:a.example:wallets:ID`. If you later move to `https://b.example`, existing credentials still name the old identity and stop working. **Decide the final domain before creating real wallets.** If you may need to move, use a domain you control and keep it pointing at the service.

## Put it behind your own domain

1. Create a DNS record for the domain pointing at the service (Render: *Settings → Custom Domains*; Docker: your load balancer).
2. TLS is required (https only; the wallet refuses plain-http issuers/verifiers in production).
3. Set `PUBLIC_URL` to that https address and redeploy.
4. Behind a proxy or load balancer, forward `X-Forwarded-*` headers (the app trusts one proxy hop by default).

Minimal nginx example:
```
server {
  listen 443 ssl http2;
  server_name wallet.example.gov.in;
  # ssl_certificate … ; ssl_certificate_key … ;
  location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```

## Docker

```
docker compose up --build            # app + PostgreSQL, rehearsal settings, http://localhost:3000
```
For production use the `Dockerfile` with your own database and the variables above:
```
docker build -t btn-open-wallet .
docker run -p 3000:3000 --env-file .env btn-open-wallet
```

## Switching from rehearsal to real use

```
ENABLE_ISSUER_KIT=false     # real issuers are other organisations
ENABLE_VERIFIER_KIT=false   # real verifiers are other organisations
SEED_DEMO=false
ALLOW_SIGNUP=false          # or true if exporters self-register
```
Then add the real issuers in **Trust registry** (or `TRUST_REGISTRY_URL`).

## Operations

- **Health**: `GET /healthz` returns 200 when the database answers.
- **Backups**: back up PostgreSQL and `MASTER_KEY` separately. Test a restore.
- **Logs**: standard output. The audit trail is in the database (`Admin → Audit`; `GET /api/admin/audit/verify` checks the hash chain).
- **Status checks**: every `STATUS_REFRESH_MINUTES` (default 15). Run **one** instance.
- **Updates**: deploy the new version; migrations run on start.
- **Rotate `MASTER_KEY`**: not supported in this version (needs re-encryption of stored data).

## Static documentation website (GitHub Pages)

The repository can publish its documentation as a website automatically (`.github/workflows/pages.yml`): in GitHub open *Settings → Pages → Source: GitHub Actions*. This is only the documentation site; the wallet itself needs a Node host as above.
