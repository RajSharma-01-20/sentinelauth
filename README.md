# SentinelAuth

[![CI](https://github.com/RajSharma-01-20/SentinelAuth/actions/workflows/ci.yml/badge.svg)](https://github.com/RajSharma-01-20/SentinelAuth/actions/workflows/ci.yml)

A multi-tenant OpenID Connect (OIDC) identity provider and access gateway with an administrator console. It features asymmetric token signing (RS256) with a published JWKS endpoint and key rotation, an Authorization Code flow hardened with PKCE (S256), strict tenant isolation, fail-closed Redis token revocation, role-based access control (RBAC), and a real-time audit stream.

Built intentionally from cryptographic and protocol primitives (**PyJWT** + **cryptography** on the backend, **WebCrypto API** on the frontend) without high-level wrapper frameworks (no Authlib, no oauthlib, no fastapi-users) so every security decision is explicit and inspectable.

**Stack:** Python 3.12, FastAPI (async), SQLAlchemy 2 + asyncpg, PostgreSQL, Redis, React 18, TypeScript, Tailwind CSS, Docker Compose.

> Status: educational identity provider and security reference architecture for portfolio and learning use. See [Limitations](#limitations).

## Screenshots

### Tenant Sign-in

Organization-aware sign-in with tenant context and the authorization protections shown in the live flow.

![SentinelAuth tenant sign-in](docs/sign-in.png)

### Token Inspector
Decoded RS256 Access and ID Tokens, header key ID (`kid`), live expiry countdown bar with color transitions, raw token reveal/copy drawer, and one-click session revocation.

![Token Inspector](docs/token-inspector.png)

### RBAC Directory
Tenant-scoped user directory with role badges (Admin, Auditor, Employee), user status, and two-step confirmable suspend/reinstate actions.

![RBAC Directory](docs/directory.png)

### Live Audit Feed
Real-time security event stream over SSE with auto-scrolling, severity filtering, pause/resume, and actor attribution.

![Live Audit Feed](docs/audit-feed.png)

## Architecture

### OIDC Authorization Code Flow with PKCE (S256)

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant Browser as Browser (SPA Console)
  participant Nginx as nginx reverse proxy
  participant IdP as SentinelAuth IdP (FastAPI)
  participant Redis as Redis (Revocation & Auth Codes)
  participant DB as PostgreSQL (Tenant Scoped)

  User->>Browser: Enters tenant slug (e.g. acme-kk)
  Browser->>Browser: Generate code_verifier (64 chars) & code_challenge (S256)
  Browser->>Browser: Store verifier, state, nonce in sessionStorage
  Browser->>Nginx: GET /oauth2/authorize?client_id=...&code_challenge=...&method=S256
  Nginx->>IdP: Proxy /oauth2/authorize
  IdP->>DB: Validate client_id and exact redirect_uri match (fails closed with 400 on mismatch)
  IdP-->>Browser: 200 OK HTML Login Form (dark/slate, session CSRF token, frame-ancestors 'none')

  User->>Browser: Submits email & password
  Browser->>Nginx: POST /oauth2/authorize (CSRF token, credentials)
  Nginx->>IdP: Proxy POST /oauth2/authorize
  IdP->>IdP: Verify rate limit & Argon2id with dummy-hash timing parity
  IdP->>Redis: Store sha256(code) -> {client_id, user_id, tenant_id, code_challenge} (60s TTL)
  IdP-->>Browser: 302 Found redirect_uri?code=...&state=...

  Browser->>Browser: Verify state matches stored state
  Browser->>Nginx: POST /oauth2/token (code, code_verifier, redirect_uri, client_id)
  Nginx->>IdP: Proxy POST /oauth2/token
  IdP->>Redis: Atomic GETDEL oidc:code:{sha256(code)} (strictly single use)
  Note over IdP,Redis: If code re-presented: log oidc.code_replay (critical) & revoke token JTI
  IdP->>IdP: Verify base64url(sha256(code_verifier)) == code_challenge (constant time)
  IdP->>IdP: Sign Access Token (aud=sentinelauth-api) & ID Token (aud=client_id) with RS256
  IdP-->>Browser: 200 OK {access_token, id_token, token_type: "Bearer", expires_in: 900}
  Browser->>Browser: Validate ID token nonce & aud client-side; store tokens in memory only
```

### Component Topology

```mermaid
flowchart LR
  B[Browser<br/>React SPA] -->|HTTPS + Bearer RS256 JWT| N[nginx<br/>static files, /api & /oauth2 proxy]
  N --> A[FastAPI OIDC Provider]
  A -->|SQLAlchemy, tenant-scoped session| P[(PostgreSQL)]
  A -->|revocation keys, S256 codes, rate limits| R[(Redis)]
  A -->|publish audit:tenant_id| R
  R -->|subscribe audit:tenant_id| A
  A -. SSE .-> B
```

Every protected request passes through `RevocationMiddleware` (RS256 signature and `kid` check, algorithm allow-list enforcement, then Redis blocklist verification), then role checks, then an async database session pinned strictly to the tenant identified in the token.

## Security Design

| Threat | Mitigation | Where |
|---|---|---|
| Reading or writing another tenant's data | `tenant_id` on every table, composite FK on audit logs, automatic ORM filter and write guard, explicit predicates in handlers, 404 for foreign IDs | `models.py`, `main.py` |
| Token forgery (`alg=none`, symmetric HMAC substitution) | Fixed algorithm allow-list (`["RS256"]`), strict `kid` lookup in Keystore, rejects HS256 and unsigned tokens | `auth.py`, `keys.py` |
| Token interception in transit | PKCE with `code_challenge_method=S256` mandatory for public clients (`plain` strictly forbidden) | `oidc.py` |
| Authorization code replay | Atomic `GETDEL` redemption on Redis key; replayed codes emit `oidc.code_replay` critical audit event and revoke original JTI | `oidc.py` |
| Open redirect attack | Exact-string redirect URI verification against database before processing; static 400 error page if invalid (never redirects) | `oidc.py` |
| Cross-site request forgery on login | Session-bound, signed CSRF token stored in Redis with 5-minute TTL on server-rendered authorization form | `oidc.py` |
| Token substitution (ID token as Access token) | Strict `token_use` claim separation (`access` vs `id`) and different audience targets (`aud`) | `auth.py`, `oidc.py` |
| Stolen or retired token still works | Short TTL (15 min), JTI blocklist in Redis with TTL equal to remaining lifetime | `auth.py` |
| Suspended user keeps access | Per-user revocation cutoff in Redis invalidates all earlier tokens immediately | `auth.py`, `main.py` |
| Revocation store outage lets tokens through | Middleware fails closed (503); Redis uses `noeviction` | `auth.py`, `docker-compose.yml` |
| Credential stuffing | Per-account and per-IP rate limits, argon2id hashing with library parameters | `auth.py`, `oidc.py` |
| Account enumeration | Identical error and equalised timing for unknown user, wrong password, or suspended account | `oidc.py` |
| Revoked session keeps a live stream | Stream re-validates the token every 5 s and terminates upon revocation | `audit.py` |
| Token leakage via URLs or storage | SSE read with `fetch` + `Authorization` header; tokens kept strictly in memory (never `localStorage`) | `frontend/src/api.ts`, `session.tsx` |
| Container compromise | Non-root users (`uid 10001`), read-only root filesystems, dropped capabilities (`cap_drop: ALL`), internal network for DB/Redis | `docker-compose.yml` |

## Run It

### 1. Generate RSA Signing Keys

Generate a 2048-bit RSA keypair for RS256 token signing (keys are kept outside git):

```bash
bash scripts/generate_keys.sh
```

### 2. Configure Environment

```bash
cp .env.example .env
# Fill in POSTGRES_PASSWORD, REDIS_PASSWORD, and DEMO_PASSWORD
# For local fictional tenants, also set SEED_DEMO_DATA=true.
```

### 3. Start Stack with Docker Compose

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up --build -d
```

On Windows, `scripts/start_local_demo.ps1` starts Docker Compose, waits for the
API readiness check, and opens the demo in your browser. Docker keeps the
database and Redis data in named volumes, so stopping and restarting the stack
does not erase the demo tenants or audit history.

Open `http://localhost:8080`:
- **Tenant:** `acme-kk` (or `globex-jp`)
- Click **"Sign in with SentinelAuth"** -> redirects to OIDC authorization page
- **Email:** `admin@acme.co.jp`
- **Password:** the value you set for `DEMO_PASSWORD` in `.env`

### 4. Public OIDC Endpoints

- Discovery metadata: `http://localhost:8080/.well-known/openid-configuration`
- Public keys: `http://localhost:8080/.well-known/jwks.json`
- UserInfo: `http://localhost:8080/oauth2/userinfo`

For an in-depth security analysis and interview study guide, see [docs/OIDC_EXPLAINED.md](docs/OIDC_EXPLAINED.md).

### Public portfolio demo (HTTPS)

SentinelAuth is an educational demonstration using fictional identities. It is
not a managed identity service and must not receive real company accounts,
production credentials, or personal data. Keep the demo isolated from customer
systems and rotate its signing key if it is ever exposed.

For an AWS-hosted portfolio demo, see [deploy/aws/README.md](deploy/aws/README.md) and the CloudFormation starter stack. It provisions an EC2 host with encrypted storage and Systems Manager access; domain setup and starting the public stack are operator steps.

For a small Linux host with a domain whose DNS points to that host:

1. Generate a fresh key and strong database/cache/demo passwords. Keep `.env`
   and `keys/jwt_private.pem` out of source control and backups shared publicly.
2. Replace the example passwords with generated 32-character hex secrets. Set
   `APP_ENV=demo`, `SEED_DEMO_DATA=true`, and the public HTTPS origin in both
   `JWT_ISSUER` and `CONSOLE_REDIRECT_URI` (`https://your-domain/callback`). Set
   `PUBLIC_HOST=your-domain` and choose a strong `DEMO_PASSWORD`.
3. On Linux, prepare the mounted key for the backend's non-root uid:
   `sudo sh scripts/prepare_compose_key.sh`.
4. Start the HTTPS-only edge and daily audit retention worker with:
   `docker compose -f docker-compose.yml -f docker-compose.public.yml --profile maintenance up --build -d`.
5. Confirm `https://your-domain/.well-known/openid-configuration` reports the
   HTTPS issuer and `https://your-domain/readyz` returns ready only when the
   API and its database/cache are available.

The public overlay publishes only HTTP/HTTPS through Caddy; there is no direct
frontend port. PostgreSQL and Redis remain on the internal Docker network.
The maintenance profile removes demo audit rows older than `AUDIT_RETENTION_DAYS`
(30 days by default). A dry run is available with `docker compose exec backend
python -m maintenance prune-audit`; deletion requires `--apply`. The background
worker is intentionally restricted to `APP_ENV=demo`. `APP_ENV=production`
rejects demo seeding, HTTP issuer/callback URLs, weak database/cache secrets,
and enabled API docs.

Back up before upgrades and on a schedule. `scripts/backup_compose.sh` writes a
PostgreSQL custom-format dump under the ignored `backups/` directory; encrypt it
before copying off-host. Restore only during a maintenance window with
`scripts/restore_compose.sh <dump>`; it prompts before replacing the database.
The first Alembic migration creates a new schema or adopts a complete existing
pre-migration schema. It refuses to proceed against a partial schema.

## Tests

Integration tests run against real PostgreSQL and Redis instances covering tenant isolation, RS256 + JWKS key rotation, OIDC authorization code flow, PKCE S256 verification, code replay detection, user suspension, and rate limiting.

```bash
# Provide local PostgreSQL and Redis at localhost:5432 and localhost:6379.
cd backend
pip install -r requirements-dev.txt
pytest -v
```

GitHub Actions provisions isolated PostgreSQL and Redis services for every run. The application Compose stack keeps its data services private on its internal network.

CI (GitHub Actions) runs the backend security tests, applies the Alembic
migration against PostgreSQL, and runs the frontend type-check and production
build on every push.

## Limitations

- Access and ID tokens only (held in memory); refresh tokens are intentionally excluded to keep attack surface minimal.
- Public clients only (PKCE mandatory); confidential client secret exchange is not implemented.
- This repository is a portfolio prototype, not a production identity provider.
- MFA, confidential clients, and self-service client management are not implemented.
- Schema changes are versioned with Alembic. The included backup/restore scripts provide a starting point; production use still needs tested recovery objectives, encrypted off-host backups, monitoring, and an incident plan.
- Demo users are seeded only when `SEED_DEMO_DATA=true`; the setting is false by default and forbidden in production mode.

## Roadmap

- TOTP / WebAuthn multi-factor authentication (MFA)
- Dynamic client registration (RFC 7591)
- User self-service, tenant management, and tested production recovery procedures
