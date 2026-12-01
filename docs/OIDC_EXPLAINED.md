# OpenID Connect (OIDC) with PKCE — Architectural Guide & Interview Handbook

This document provides a comprehensive, plain-English breakdown of SentinelAuth's OpenID Connect (OIDC) identity provider implementation, explaining the underlying cryptography, security trade-offs, attack mitigations, and common interview questions.

---

## 1. What is OpenID Connect (OIDC)?

- **OAuth 2.0** is an *authorization* framework. It lets a client application obtain limited access to an HTTP resource (an API) on behalf of a resource owner without seeing their credentials. It answers: *"What is this client allowed to do?"*
- **OpenID Connect (OIDC)** is an *identity* layer built on top of OAuth 2.0. It standardizes *authentication*. It answers: *"Who is the user currently signed in?"*

In SentinelAuth:
- **SentinelAuth Backend** is the **OpenID Provider (OP)** / Authorization Server.
- **SentinelAuth Admin Console (React SPA)** is a **Public Client** (Relying Party).
- **SentinelAuth Directory & Audit Endpoints** are the **Resource Servers (APIs)**.

---

## 2. End-to-End Authorization Code Flow with PKCE (S256)

```mermaid
sequenceDiagram
    autonumber
    actor User as User Browser
    participant SPA as React Console (Public Client)
    participant OP as SentinelAuth OP (/oauth2/*)
    participant Redis as Redis (KV & Pub/Sub)
    participant API as SentinelAuth API (/api/*)

    Note over SPA: 1. Generate code_verifier (64 chars)<br/>2. Compute code_challenge = base64url(sha256(verifier))<br/>3. Generate state & nonce<br/>4. Store verifier, state, nonce in sessionStorage
    SPA->>OP: GET /oauth2/authorize?client_id=...&redirect_uri=...&scope=openid profile email roles&code_challenge=...&code_challenge_method=S256&state=...&nonce=...&tenant=acme-kk
    Note over OP: 5. Exact-match client_id and redirect_uri.<br/>If mismatch: show error page (NEVER redirect).<br/>Bind params to short-lived CSRF session.
    OP-->>User: Render Server-Side Login Page (Dark Slate UI + CSRF token)

    User->>OP: POST /oauth2/authorize (email, password, csrf_token)
    Note over OP: 6. Enforce login rate limits.<br/>7. Argon2id password verification off event loop.<br/>8. On success: generate 32-byte code.<br/>Store code hash in Redis (60s TTL).
    OP-->>SPA: 302 Redirect to redirect_uri?code=...&state=...

    Note over SPA: 9. Compare state to sessionStorage.<br/>Retrieve code_verifier and nonce.<br/>Clear sessionStorage.
    SPA->>OP: POST /oauth2/token (grant_type=authorization_code, code, code_verifier, redirect_uri, client_id)
    Note over OP: 10. Atomic GETDEL of code from Redis.<br/>If missing: check replay record & revoke issued token.<br/>11. Verify PKCE: base64url(sha256(verifier)) == challenge.<br/>12. Issue RS256 Access Token (aud=API) & ID Token (aud=client_id).
    OP-->>SPA: 200 OK: { access_token, id_token, token_type: "Bearer", expires_in: 900 }

    Note over SPA: 13. Verify ID token RS256 signature, issuer, audience, time and nonce.<br/>14. Strip code from URL.<br/>15. Hold tokens in memory only (never localStorage).
    SPA->>API: GET /api/users (Authorization: Bearer <access_token>)
    Note over API: 16. RevocationMiddleware checks signature via JWKS,<br/>checks Redis revocation blocklist, binds tenant DB session.
    API-->>SPA: 200 OK: [ users in tenant ]
```

---

## 3. Core Security Primitives Explained

### A. What is the Authorization Code?
The authorization code is an opaque, short-lived (60 seconds), single-use credential issued by the authorization server. It proves that the resource owner authenticated and authorized the client. 

**Why not return tokens directly to the browser (like the deprecated Implicit Flow)?**
Tokens in URL fragments or query parameters are exposed to browser history, proxy access logs, and referrer headers. Returning an ephemeral code over the front-channel and exchanging it directly over the back-channel (`fetch` POST) ensures access and ID tokens are never exposed in browser URLs.

### B. What is PKCE and What Attack Does it Stop?
**PKCE** stands for **Proof Key for Code Exchange** (RFC 7636).

- **The Attack (Authorization Code Interception Attack):**
  On mobile devices and single-page apps, multiple applications or malicious browser extensions can register custom URL schemes or observe URL navigation. If an attacker intercepts the `code` from the redirect URI, they could exchange it at `/oauth2/token` and obtain user tokens.
- **How PKCE Stops It:**
  1. The client generates a high-entropy cryptographically random string called the `code_verifier`.
  2. The client calculates the SHA-256 hash of this string: `code_challenge = base64url(sha256(code_verifier))`.
  3. The client sends *only* the `code_challenge` in the initial authorization request.
  4. When exchanging the code at `/oauth2/token`, the client must present the raw `code_verifier`.
  5. The authorization server hashes the verifier and verifies it matches the original challenge.
  Even if an eavesdropper intercepts the authorization code in flight, they cannot exchange it because they do not have the raw `code_verifier` (which never left the client's memory/sessionStorage).
- **Why `plain` PKCE is Forbidden:**
  The `plain` method sends the raw verifier directly as the challenge (`challenge == verifier`), which provides zero protection if the initial request is intercepted. SentinelAuth strictly enforces `code_challenge_method=S256`.

### C. `state` vs `nonce`
| Parameter | Where it Lives | Purpose |
|---|---|---|
| **`state`** | Query parameter in `/oauth2/authorize` and redirect URI | **CSRF Mitigation:** Binds the authorization request to the user's browser session. The client generates a random string, stores it, and verifies that the redirect contains the exact same value, preventing attackers from tricking users into completing an authorization flow initiated by an attacker. |
| **`nonce`** | In authorization request and embedded inside the **ID Token** claims | **Replay Protection:** Binds the client session directly into the cryptographically signed ID Token. The client verifies that the `nonce` in the decoded ID token matches its locally generated value, ensuring an attacker cannot replay a captured ID token from a different session. |

### D. Access Token vs ID Token
| Property | Access Token | ID Token |
|---|---|---|
| **Standard** | OAuth 2.0 (RFC 6749 / RFC 9068) | OpenID Connect Core 1.0 |
| **Intended Consumer** | **Resource Server (API)** | **Client Application (Console SPA)** |
| **Audience (`aud`)** | `sentinelauth-api` | `sentinelauth-console` (Client ID) |
| **Purpose** | Authorizes API calls | Proves identity & authentication event |
| **Contains** | `sub`, `tid`, `role`, `jti`, `token_use="access"` | `sub`, `auth_time`, `nonce`, `token_use="id"`, email, name |
| **API Enforcement** | Accepted by `RevocationMiddleware` | **Rejected with 401** if presented as bearer token |

### E. Why RS256 + JWKS Beats HS256
- **HS256 (HMAC-SHA256):** Symmetric encryption. The exact same secret key used to sign tokens must be distributed to every API server and microservice that needs to verify tokens. If a single resource server is compromised, the attacker can forge valid tokens for the entire system.
- **RS256 (RSA Signature with SHA-256):** Asymmetric cryptography. SentinelAuth signs tokens using a private RSA key (`jwt_private.pem`, 2048+ bits). Downstream services and third-party relying parties only need the public key (`/.well-known/jwks.json`) to verify signatures. The private key never leaves the authorization server.

### F. Key Rotation with `kid` and RFC 7638 Thumbprints
1. Every RSA public key has a unique, deterministic **Key ID (`kid`)** calculated as its RFC 7638 SHA-256 JWK Thumbprint:
   $$\text{kid} = \text{base64url}(\text{SHA-256}(\text{"\{\"e\":\"...\",\"kty\":\"RSA\",\"n\":\"...\"\}"}))$$
2. When SentinelAuth signs a token, it embeds the `kid` in the JWT header: `{"alg": "RS256", "kid": "..."}`.
3. SentinelAuth serves both current and previous public keys at `/.well-known/jwks.json`.
4. During verification, `decode_token` reads the unverified header `kid`, looks up the corresponding public key, and verifies the signature. This enables seamless zero-downtime key rotation: existing tokens signed by the previous key remain valid until their expiration, while all new tokens use the current key.

### G. Single-Use Code Replay Detection
1. Authorization codes are retrieved and removed atomically in Redis using `GETDEL oidc:code:{sha256(code)}`.
2. When a code is successfully exchanged, a record of its consumption is stored in Redis: `oidc:consumed:{sha256(code)} -> {jti, exp, user_id, tenant_id}`.
3. If an attacker attempts to reuse the same authorization code, `GETDEL` returns `None`, and the replay check triggers:
   - Emits an **`oidc.code_replay`** security event with severity **`critical`** to PostgreSQL and the live Redis audit stream.
   - Immediately revokes the access token (`jti`) that was issued to the original user, shutting down the compromised session.

---

## 4. Top 10 Security & OIDC Interview Questions

#### 1. Why must the authorization server validate `client_id` and `redirect_uri` before checking anything else, and why must it NOT redirect if they are invalid?
> **Answer:** If the server redirected on an invalid `redirect_uri` or unknown `client_id`, an attacker could supply an arbitrary URL (e.g. `https://evil.com`) and error parameters, turning the authorization server into an **Open Redirector**. Attackers use open redirectors to construct trusted-looking phishing links. By displaying a static 400 error page without redirection when `client_id` or `redirect_uri` fails exact matching, the server eliminates open redirect vulnerabilities.

#### 2. Why does SentinelAuth store the SHA-256 hash of authorization codes in Redis rather than the raw code?
> **Answer:** Defense-in-depth. If an attacker gains unauthorized read access to Redis memory or a Redis persistence dump (`dump.rdb`), having plaintext authorization codes would allow them to race the client and exchange the codes for tokens. Storing `sha256(code)` ensures that dumped keys cannot be used to redeem tokens at the token endpoint.

#### 3. Why are access tokens kept purely in memory rather than `localStorage` or `sessionStorage` in the React console?
> **Answer:** `localStorage` and `sessionStorage` are accessible to any JavaScript running on the origin. If any third-party dependency, npm package, or XSS vulnerability injects malicious script into the page, it can read all tokens from storage and exfiltrate them. In-memory storage means the token cannot be accessed from storage APIs. The trade-off is that refreshing the browser requires a re-login, which is the exact behavior desired for high-security administrative consoles.

#### 4. What is the difference between `state` and `nonce` in OIDC?
> **Answer:** `state` is an OAuth 2.0 parameter used for client-side CSRF defense; it binds the redirect request back to the browser session that initiated it. `nonce` is an OIDC-specific parameter that is embedded directly into the signed ID Token payload by the authorization server. The client checks that `id_token.nonce == stored_nonce`, preventing ID token replay attacks.

#### 5. Why should an API reject an ID Token presented in the `Authorization: Bearer` header?
> **Answer:** An ID Token has the client's application ID as its audience (`aud = "sentinelauth-console"`). Its purpose is identity verification for the client, not resource access. If an API accepted ID Tokens as authorization credentials, any client application that obtains an ID token from a user could replay it against any other API resource, violating the principle of least privilege and audience restriction. SentinelAuth checks `token_use == "access"` and `aud == "sentinelauth-api"`.

#### 6. Why is PKCE mandatory for Single-Page Applications (SPAs) even if they run over HTTPS?
> **Answer:** SPAs are **Public Clients**; they cannot securely maintain a client secret because all client-side code and assets are delivered to the user's browser. Without PKCE, any party that intercepts the authorization code (via browser history, browser extensions, or network monitoring) could exchange it at the token endpoint with no secret required. PKCE ensures that only the entity that originally created the cryptographically generated `code_verifier` in browser memory can complete the exchange.

#### 7. Why does Redis use `--maxmemory-policy noeviction` instead of volatile-lru?
> **Answer:** SentinelAuth uses Redis to store active revocation blocklists (`revoked:jti:*` and `revoked:user:*`). Under standard LRU eviction policies, high memory pressure causes Redis to silently evict old keys. Evicting a revocation key would resurrect a revoked or suspended user's token. With `noeviction`, Redis refuses writes with an error, causing the revocation middleware to fail closed (HTTP 503) rather than allowing revoked sessions through.

#### 8. How does SentinelAuth prevent timing attacks during user authentication?
> **Answer:** In `auth.py` and `oidc.py`, when a user enters an invalid tenant or unknown email, the system still runs `verify_password(DUMMY_HASH, password)` using Argon2id. Because Argon2id is intentionally computationally expensive, skipping password hashing for non-existent users would allow attackers to measure response times to enumerate registered email addresses. Always running password verification ensures equal execution timing.

#### 9. Why does `_set_suspended` return 404 instead of 403 when operating on another tenant's user ID?
> **Answer:** To prevent cross-tenant resource enumeration. Returning `403 Forbidden` confirms to an attacker that the targeted UUID actually exists in the database. Returning `404 Not Found` makes entities belonging to other tenants completely invisible, giving the caller zero information about the existence of records outside their own tenant.

#### 10. How does the live audit stream handle session revocation in real-time?
> **Answer:** The SSE endpoint (`/api/audit/stream`) outlives individual HTTP request cycles. Every 5 seconds, the streaming generator explicitly re-checks the token expiration and queries Redis `is_revoked(principal.jti, principal.user_id, principal.iat)`. If the session or user was revoked, the stream emits an `event: terminated` frame, breaks the loop, and unsubscribes from the Redis pub/sub channel immediately.

