# SentinelAuth

[![CI](https://github.com/RajSharma-01-20/SentinelAuth/actions/workflows/ci.yml/badge.svg)](https://github.com/RajSharma-01-20/SentinelAuth/actions/workflows/ci.yml)

A multi-tenant OpenID Connect (OIDC) identity provider and access gateway with an administrator console. It features asymmetric token signing (RS256) with a published JWKS endpoint and key rotation, an Authorization Code flow hardened with PKCE (S256), strict tenant isolation, fail-closed Redis token revocation, role-based access control (RBAC), and a real-time audit stream.

Built intentionally from cryptographic and protocol primitives (**PyJWT** + **cryptography** on the backend, **WebCrypto API** on the frontend) without high-level wrapper frameworks (no Authlib, no oauthlib, no fastapi-users) so every security decision is explicit and inspectable.

**Stack:** Python 3.12, FastAPI (async), SQLAlchemy 2 + asyncpg, PostgreSQL, Redis, React 18, TypeScript, Tailwind CSS, Docker Compose.

> Status: educational identity provider and security reference architecture for portfolio and learning use. See [Limitations](#limitations).

## Screenshots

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
```

### 3. Start Stack with Docker Compose

```bash
docker compose up --build -d
```

Open `http://localhost:8080`:
- **Tenant:** `acme-kk` (or `globex-corp`)
- Click **"Sign in with SentinelAuth"** -> redirects to OIDC authorization page
- **Email:** `admin@acme.co.jp`
- **Password:** your configured `DEMO_PASSWORD` (default: `SentinelDemo2026!`)

### 4. Public OIDC Endpoints

- Discovery metadata: `http://localhost:8080/.well-known/openid-configuration`
- Public keys: `http://localhost:8080/.well-known/jwks.json`
- UserInfo: `http://localhost:8080/oauth2/userinfo`

For an in-depth security analysis and interview study guide, see [docs/OIDC_EXPLAINED.md](docs/OIDC_EXPLAINED.md).

## Tests

Integration tests run against real PostgreSQL and Redis instances covering tenant isolation, RS256 + JWKS key rotation, OIDC authorization code flow, PKCE S256 verification, code replay detection, user suspension, and rate limiting.

```bash
# Run tests inside Docker test container
docker compose up -d postgres redis
cd backend
pip install -r requirements-dev.txt
pytest -v
```

CI (GitHub Actions) runs the 22 backend security tests and the frontend type-check and Vite production build on every push.

## Limitations

- Access and ID tokens only (held in memory); refresh tokens are intentionally excluded to keep attack surface minimal.
- Public clients only (PKCE mandatory); confidential client secret exchange is not implemented.
- Schema initialized at application startup; production deployments should use Alembic migrations.
- Demo users are seeded automatically for tenant demonstration.

## Roadmap

- TOTP / WebAuthn multi-factor authentication (MFA)
- Dynamic client registration (RFC 7591)
- User self-service and tenant management portal
- Alembic database migration pipeline
