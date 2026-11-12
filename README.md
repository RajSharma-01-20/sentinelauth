# SentinelAuth

[![CI](https://github.com/RajSharma-01-20/SentinelAuth/actions/workflows/ci.yml/badge.svg)](https://github.com/RajSharma-01-20/SentinelAuth/actions/workflows/ci.yml)

A multi-tenant SSO and access gateway prototype with an administrator console. It focuses on the security properties such a product depends on: tenant isolation, token revocation, role-based access control and a real-time audit trail.

**Stack:** Python 3.12, FastAPI (async), SQLAlchemy 2 + asyncpg, PostgreSQL, Redis, React 18, TypeScript, Tailwind CSS, Docker Compose.

> Status: working prototype for learning and portfolio use, not a production identity provider. See [Limitations](#limitations).

<!-- Add screenshots here: docs/token-inspector.png, docs/directory.png, docs/audit-feed.png -->

## Screenshots

### Token Inspector
Decoded JWT claims, live expiry countdown bar with color transitions, raw token reveal/copy, and one-click session revocation.

![Token Inspector](docs/token-inspector.png)

### RBAC Directory
Tenant-scoped user directory with role badges (Admin, Auditor, Employee), user status, and two-step confirmable suspend/reinstate actions.

![RBAC Directory](docs/directory.png)

### Live Audit Feed
Real-time security event stream over SSE with auto-scrolling, severity filtering, pause/resume, and actor attribution.

![Live Audit Feed](docs/audit-feed.png)

## Features

- **Token inspector:** decoded JWT, live expiry countdown, one-click session revocation.
- **RBAC directory:** users per tenant with roles (Admin, Auditor, Employee); Admins can suspend and reinstate users.
- **Live audit feed:** security events (failed logins, revoked tokens, suspensions) streamed over Server-Sent Events.

## Architecture

```mermaid
flowchart LR
  B[Browser<br/>React SPA] -->|HTTPS + Bearer JWT| N[nginx<br/>static files, /api proxy]
  N --> A[FastAPI]
  A -->|SQLAlchemy, tenant-scoped session| P[(PostgreSQL)]
  A -->|revocation keys, rate limits| R[(Redis)]
  A -->|publish audit:tenant_id| R
  R -->|subscribe audit:tenant_id| A
  A -. SSE .-> B
```

Every `/api/*` request passes through `RevocationMiddleware` (signature check, then Redis blocklist), then role checks, then a database session pinned to the tenant in the token.

## Security design

| Threat | Mitigation | Where |
|---|---|---|
| Reading or writing another tenant's data | `tenant_id` on every table, composite FK on audit logs, automatic ORM filter and write guard, explicit predicates in handlers, 404 for foreign IDs | `models.py`, `main.py` |
| Stolen or retired token still works | Short TTL (15 min), JTI blocklist in Redis with TTL equal to remaining lifetime | `auth.py` |
| Suspended user keeps access | Per-user revocation cutoff in Redis invalidates all earlier tokens | `auth.py`, `main.py` |
| Revocation store outage lets tokens through | Middleware fails closed (503); Redis uses `noeviction` | `auth.py`, `docker-compose.yml` |
| Token forgery (`alg=none`, wrong key) | Fixed algorithm allow-list, required claims, issuer and audience checks | `auth.py` |
| Credential stuffing | Per-account and per-IP rate limits, argon2id hashing | `auth.py` |
| Account enumeration | Identical error and equalised timing for unknown user, wrong password, suspended | `main.py` |
| Revoked session keeps a live stream | Stream re-validates the token every 5 s and terminates | `audit.py` |
| Token leakage via URLs or storage | SSE read with `fetch` + header (not `EventSource` + query string); token kept in memory only | `frontend/src/api.ts` |
| Container compromise | Non-root, read-only filesystem, dropped capabilities, internal network for DB/Redis | `docker-compose.yml` |

## Run it

```bash
cp .env.example .env        # then fill in every value
docker compose up --build
# open http://localhost:8080  (demo: tenant acme-kk, admin@acme.co.jp, your DEMO_PASSWORD)
```

## Tests

Integration tests run against real PostgreSQL and Redis and cover tenant isolation, revocation, suspension, RBAC, forged and expired tokens, rate limiting and per-tenant audit logs.

```bash
docker compose up -d postgres redis   # or any local Postgres/Redis
cd backend
pip install -r requirements-dev.txt
pytest -v
```

CI (GitHub Actions) runs the backend tests and the frontend type-check and build on every push.

## Limitations

- Password login only. It does **not** implement SAML or OpenID Connect yet.
- HS256 with a shared secret; production should use asymmetric keys with rotation and a JWKS endpoint.
- Access token only (kept in memory); no refresh tokens, so a page reload signs you out.
- Tables are created at startup; a real deployment needs migrations (Alembic).
- No user-creation or role-editing UI; demo users come from the seed.

## Roadmap

OIDC authorization code flow with PKCE, RS256 + JWKS, TOTP multi-factor authentication, user management UI, Alembic migrations.
