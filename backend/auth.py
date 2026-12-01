"""Authentication primitives: password hashing, JWT issue/verify with RS256 + JWKS,
Redis-backed revocation, login throttling, the revocation middleware and RBAC dependencies.

Request flow for protected calls (/api/* and /oauth2/userinfo):
    RevocationMiddleware  -> verifies RS256 signature/kid/claims, checks Redis blocklist,
                             stores verified claims on request.state   (401/503)
    get_principal         -> reads those claims (fails closed if absent)
    require_roles(...)    -> RBAC check                                 (403)
    get_tenant_db         -> DB session pinned to the token's tenant
"""
import asyncio
import hashlib
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request, status
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from config import get_keystore, get_settings
from models import RoleName, Tenant, User, tenant_session

settings = get_settings()
JWT_ALG = "RS256"  # Pinned allow-list: never trust header-derived algorithms

redis_client: Redis = Redis.from_url(settings.redis_url, decode_responses=True)

# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #
_ph = PasswordHasher()  # argon2id with library defaults
# Verified against when the account does not exist, so "unknown user" and
# "wrong password" cost the same time and can't be told apart by timing.
DUMMY_HASH = _ph.hash("sentinelauth-timing-equaliser")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def client_ip(request: Request) -> str:
    """Extract client IP, falling back to 'unknown' if not present."""
    return request.client.host if request.client else "unknown"


async def verify_password(stored_hash: str, password: str) -> bool:
    def _verify() -> bool:
        try:
            return _ph.verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            return False

    # argon2 is deliberately CPU-heavy: keep it off the event loop, otherwise
    # a burst of logins would stall SSE streams and every other request.
    return await asyncio.to_thread(_verify)


# --------------------------------------------------------------------------- #
# JWT (RS256 with key rotation via JWKS)
# --------------------------------------------------------------------------- #
def issue_access_token(
    user: User, tenant: Tenant, scope: str = "openid profile email roles"
) -> tuple[str, dict]:
    """Issue a tenant-bound access token signed with the current RSA private key."""
    keystore = get_keystore()
    now = int(time.time())
    claims = {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": str(user.id),
        "tid": str(user.tenant_id),             # tenant comes from the token, never the client
        "jti": uuid.uuid4().hex,                # unique id = the revocation handle
        "iat": now,
        "exp": now + settings.access_token_ttl_seconds,
        "token_use": "access",
        "scope": scope,
        # Display-only convenience claims for the UI.
    }
    scopes = set(scope.split())
    if "email" in scopes:
        claims["email"] = user.email
    if "profile" in scopes:
        claims.update({"name": user.display_name, "tenant_slug": tenant.slug,
                       "tenant_name": tenant.name})
    if "roles" in scopes:
        claims["role"] = user.role.name
    token = jwt.encode(
        claims,
        keystore.private_key,
        algorithm=JWT_ALG,
        headers={"kid": keystore.current_kid},
    )
    return token, claims


def issue_id_token(
    user: User,
    tenant: Tenant,
    client_id: str,
    nonce: str,
    auth_time: int,
    scope: str,
) -> tuple[str, dict]:
    """Issue an OIDC ID token with aud=client_id and the client's nonce."""
    keystore = get_keystore()
    now = int(time.time())
    claims = {
        "iss": settings.jwt_issuer,
        "sub": str(user.id),
        "aud": client_id,                      # Client ID is the audience of the ID token
        "exp": now + settings.access_token_ttl_seconds,
        "iat": now,
        "auth_time": auth_time,
        "nonce": nonce,
        "token_use": "id",
    }
    scopes = set(scope.split())
    if "email" in scopes:
        claims["email"] = user.email
    if "profile" in scopes:
        claims.update({"name": user.display_name, "tenant_slug": tenant.slug,
                       "tenant_name": tenant.name})
    if "roles" in scopes:
        claims["role"] = user.role.name
    token = jwt.encode(
        claims,
        keystore.private_key,
        algorithm=JWT_ALG,
        headers={"kid": keystore.current_kid},
    )
    return token, claims


def decode_token(token: str) -> dict:
    """Verify RS256 signature, expiry, issuer and audience against the JWKS keystore.
    The algorithms allow-list is strictly ['RS256'] - never derive it from the header.
    Key is looked up by 'kid'; unknown 'kid', HS256, or 'alg=none' is rejected.
    ID tokens are strictly rejected as access tokens via token_use check.
    """
    try:
        hdr = jwt.get_unverified_header(token)
    except Exception as exc:
        raise jwt.PyJWTError("Malformed token header") from exc

    if hdr.get("alg") != JWT_ALG:
        raise jwt.PyJWTError("Algorithm not allowed; only RS256 is accepted")

    kid = hdr.get("kid")
    if not kid:
        raise jwt.PyJWTError("Missing kid header")

    keystore = get_keystore()
    pub = keystore.get_public_key_by_kid(kid)
    if pub is None:
        raise jwt.PyJWTError(f"Unknown kid: {kid}")

    claims = jwt.decode(
        token,
        pub,
        algorithms=[JWT_ALG],
        audience=settings.jwt_audience,
        issuer=settings.jwt_issuer,
        options={"require": ["exp", "iat", "jti", "sub", "tid", "token_use"]},
    )
    if claims.get("token_use") != "access":
        raise jwt.PyJWTError("Token is not an access token")

    return claims


# --------------------------------------------------------------------------- #
# Revocation (Redis)
# --------------------------------------------------------------------------- #
def _jti_key(jti: str) -> str:
    return f"revoked:jti:{jti}"


def _user_key(user_id: str) -> str:
    return f"revoked:user:{user_id}"


async def revoke_jti(jti: str, exp: int) -> None:
    """Block one token. TTL = remaining lifetime: once the token would have
    expired anyway the entry is useless, so Redis can drop it."""
    ttl = max(exp - int(time.time()), 1)
    await redis_client.set(_jti_key(jti), "1", ex=ttl)


async def revoke_user_sessions(user_id: uuid.UUID) -> None:
    """Kill every outstanding token of a user (used on suspension) by storing a
    cut-off time: any token issued at or before it is rejected. One key instead
    of tracking every JTI. TTL = max token lifetime, after which all older
    tokens are expired anyway."""
    await redis_client.set(
        _user_key(str(user_id)), str(int(time.time())), ex=settings.access_token_ttl_seconds
    )


async def is_revoked(jti: str, user_id: str, iat: int) -> bool:
    pipe = redis_client.pipeline(transaction=False)
    pipe.exists(_jti_key(jti))
    pipe.get(_user_key(user_id))
    jti_hit, cutoff = await pipe.execute()
    if jti_hit:
        return True
    return cutoff is not None and iat <= int(cutoff)


# --------------------------------------------------------------------------- #
# Login throttling (fixed window counters in Redis)
# --------------------------------------------------------------------------- #
async def _within_limit(key: str, limit: int, window: int) -> bool:
    pipe = redis_client.pipeline(transaction=True)
    pipe.set(key, 0, ex=window, nx=True)  # create with TTL atomically, never an immortal key
    pipe.incr(key)
    *_, count = await pipe.execute()
    return count <= limit


async def enforce_login_rate_limit(ip: str, tenant: str, email: str) -> None:
    limit, window = settings.login_rate_limit, settings.login_rate_window_seconds
    # Hash the account key: bounded length and no user-controlled text in key names.
    acct = hashlib.sha256(f"{tenant}:{email}".encode()).hexdigest()[:32]
    try:
        ok_account = await _within_limit(f"rl:login:acct:{acct}", limit, window)
        ok_ip = await _within_limit(f"rl:login:ip:{ip}", limit * 5, window)  # NAT-friendly
    except RedisError:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Service temporarily unavailable.")
    if not (ok_account and ok_ip):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many sign-in attempts. Try again later.",
            headers={"Retry-After": str(window)},
        )


# --------------------------------------------------------------------------- #
# Revocation middleware (pure ASGI so it never buffers SSE streams)
# --------------------------------------------------------------------------- #
PUBLIC_PATHS = frozenset({
    "/oauth2/authorize",
    "/oauth2/token",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/healthz",
    "/docs",
    "/openapi.json",
})


async def _deny(scope: Scope, receive: Receive, send: Send, code: int, msg: str) -> None:
    headers = {"WWW-Authenticate": "Bearer"} if code == 401 else {}
    await JSONResponse({"detail": msg}, status_code=code, headers=headers)(scope, receive, send)


class RevocationMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        # Intercept /api/* and /oauth2/userinfo; bypass everything else or explicit public paths
        is_protected = (
            (path.startswith("/api/") or path == "/oauth2/userinfo")
            and path not in PUBLIC_PATHS
            and not path.startswith("/.well-known/")
        )
        if scope["type"] != "http" or not is_protected:
            await self.app(scope, receive, send)
            return

        raw = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        scheme, _, token = raw.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return await _deny(scope, receive, send, 401, "Missing bearer token.")

        try:
            claims = decode_token(token)
        except jwt.PyJWTError:
            # One generic message: don't tell attackers *why* verification failed.
            return await _deny(scope, receive, send, 401, "Invalid or expired token.")

        try:
            revoked = await is_revoked(claims["jti"], claims["sub"], int(claims["iat"]))
        except RedisError:
            # FAIL CLOSED: if we can't prove the token is still good, refuse it.
            return await _deny(scope, receive, send, 503, "Session store unavailable.")
        if revoked:
            return await _deny(scope, receive, send, 401, "Token has been revoked.")

        scope.setdefault("state", {})["claims"] = claims
        await self.app(scope, receive, send)


# --------------------------------------------------------------------------- #
# Principal + RBAC dependencies
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: str
    jti: str
    iat: int
    exp: int
    email: str
    name: str
    tenant_slug: str
    tenant_name: str
    scope: str

    @classmethod
    def from_claims(cls, c: dict) -> "Principal":
        return cls(
            user_id=uuid.UUID(c["sub"]),
            tenant_id=uuid.UUID(c["tid"]),
            role=c.get("role", ""),
            jti=c["jti"],
            iat=int(c["iat"]),
            exp=int(c["exp"]),
            email=c.get("email", ""),
            name=c.get("name", ""),
            tenant_slug=c.get("tenant_slug", ""),
            tenant_name=c.get("tenant_name", ""),
            scope=c.get("scope", ""),
        )


async def get_principal(request: Request) -> Principal:
    claims = getattr(request.state, "claims", None)
    if claims is None:
        # Reached a protected route without the middleware having vetted the
        # token (misconfiguration): refuse rather than trust anything.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated.")
    return Principal.from_claims(claims)


def require_roles(*allowed: RoleName) -> Callable[..., Principal]:
    names = {r.value for r in allowed}

    async def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in names:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You don't have access to this resource.")
        return principal

    return dependency


async def get_tenant_db(principal: Principal = Depends(get_principal)) -> AsyncIterator[AsyncSession]:
    """DB session whose automatic tenant filter is bound to the *token's* tenant."""
    async with tenant_session(principal.tenant_id) as session:
        yield session
