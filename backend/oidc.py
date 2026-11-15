"""OpenID Connect (OIDC) Provider implementation with PKCE (S256) and RS256 signing.

Security properties:
  - Exact-match validation on client_id and redirect_uri BEFORE any redirection (no open redirects).
  - PKCE mandatory (S256 only; plain method strictly forbidden).
  - Single-use authorization codes stored by SHA-256 hash in Redis with atomic GETDEL.
  - Replay attack detection: re-used codes emit critical audit events and revoke issued tokens.
  - Distinct audiences: Access Token aud=API audience, ID Token aud=client_id.
  - No credentials or verifiers logged or leaked into URLs.
"""
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import audit
from auth import (
    DUMMY_HASH, Principal, client_ip, enforce_login_rate_limit,
    get_principal, issue_access_token, issue_id_token, redis_client,
    revoke_jti, verify_password,
)
from config import get_keystore, get_settings
from models import OAuthClient, SessionLocal, Tenant, User, utcnow

log = logging.getLogger("sentinelauth.oidc")
settings = get_settings()

router = APIRouter(tags=["oidc"])

# RFC 7636: code_verifier must be [A-Za-z0-9\-._~] with length 43-128
PKCE_VERIFIER_REGEX = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def _b64url_sha256(val: str) -> str:
    digest = hashlib.sha256(val.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _render_error_page(title: str, detail: str, code: int = 400) -> HTMLResponse:
    """Error page shown when client_id or redirect_uri is invalid. MUST NEVER REDIRECT."""
    html = f"""<!doctype html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8">
  <title>SentinelAuth - Error</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body {{ background: #0f172a; color: #e2e8f0; font-family: system-ui, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
    .card {{ background: rgba(30, 41, 59, 0.5); border: 1px solid #334155; padding: 2rem; border-radius: 0.5rem; max-width: 24rem; width: 100%; }}
    h1 {{ font-size: 1.125rem; font-weight: 600; margin: 0 0 0.5rem 0; color: #f87171; }}
    p {{ color: #94a3b8; font-size: 0.875rem; margin: 0; line-height: 1.4; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{title}</h1>
    <p>{detail}</p>
  </div>
</body>
</html>"""
    return HTMLResponse(
        content=html,
        status_code=code,
        headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'",
            "Cache-Control": "no-store",
        },
    )


def _render_login_page(
    tenant_name: str,
    tenant_slug: str,
    csrf_token: str,
    error: str | None = None,
) -> HTMLResponse:
    """Render the server-side login page matching the console's dark/slate styling."""
    error_html = (
        f'<div style="background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); color: #fca5a5; padding: 0.5rem 0.75rem; border-radius: 0.25rem; font-size: 0.875rem; margin-bottom: 1rem;">{error}</div>'
        if error
        else ""
    )
    html = f"""<!doctype html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8">
  <title>SentinelAuth - Sign in</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    * {{ box-sizing: border-box; }}
    body {{ background: #0f172a; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1.5rem; }}
    .card {{ background: rgba(30, 41, 59, 0.4); border: 1px solid #334155; padding: 1.5rem; border-radius: 0.375rem; width: 100%; max-width: 24rem; }}
    .brand {{ display: flex; align-items: center; gap: 0.625rem; margin-bottom: 1.25rem; }}
    .brand svg {{ width: 1.25rem; height: 1.25rem; color: #38bdf8; }}
    .brand span {{ font-weight: 600; font-size: 1rem; color: #f8fafc; }}
    .tenant-badge {{ display: inline-flex; align-items: center; gap: 0.375rem; background: rgba(15, 23, 42, 0.6); border: 1px solid #334155; padding: 0.25rem 0.5rem; border-radius: 0.25rem; font-size: 0.75rem; color: #94a3b8; margin-bottom: 1rem; }}
    .field {{ margin-bottom: 0.875rem; }}
    label {{ display: block; font-size: 0.875rem; color: #94a3b8; margin-bottom: 0.25rem; }}
    input[type="email"], input[type="password"] {{ width: 100%; height: 2.25rem; background: rgba(2, 6, 23, 0.5); border: 1px solid #334155; border-radius: 0.25rem; padding: 0 0.75rem; color: #f8fafc; font-size: 0.875rem; outline: none; }}
    input:focus {{ border-color: #38bdf8; }}
    button {{ width: 100%; height: 2.25rem; background: #0ea5e9; color: #020617; font-weight: 500; font-size: 0.875rem; border: none; border-radius: 0.25rem; cursor: pointer; margin-top: 1.25rem; transition: background 0.15s; }}
    button:hover {{ background: #38bdf8; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      <span>SentinelAuth</span>
    </div>
    <div class="tenant-badge">
      <span>Tenant:</span>
      <strong style="color: #cbd5e1;">{tenant_name}</strong>
      <code>({tenant_slug})</code>
    </div>
    {error_html}
    <form method="POST" action="/oauth2/authorize">
      <input type="hidden" name="csrf_token" value="{csrf_token}">
      <div class="field">
        <label for="email">Email</label>
        <input type="email" id="email" name="email" required autocomplete="username" autofocus>
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input type="password" id="password" name="password" required autocomplete="current-password">
      </div>
      <button type="submit">Sign in</button>
    </form>
  </div>
</body>
</html>"""
    return HTMLResponse(
        content=html,
        status_code=200 if not error else 401,
        headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'",
            "Cache-Control": "no-store",
        },
    )


# --------------------------------------------------------------------------- #
# Discovery and JWKS
# --------------------------------------------------------------------------- #
@router.get("/.well-known/openid-configuration", response_class=JSONResponse)
async def openid_configuration() -> JSONResponse:
    """OIDC Provider Discovery Document (RFC 8414)."""
    issuer = settings.jwt_issuer.rstrip("/")
    return JSONResponse(
        content={
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/oauth2/authorize",
            "token_endpoint": f"{issuer}/oauth2/token",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "userinfo_endpoint": f"{issuer}/oauth2/userinfo",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "subject_types_supported": ["public"],
            "scopes_supported": ["openid", "profile", "email"],
            "token_endpoint_auth_methods_supported": ["none"],
        },
        headers={"Cache-Control": "public, max-age=3600"},
    )


@router.get("/.well-known/jwks.json", response_class=JSONResponse)
async def jwks() -> JSONResponse:
    """Public JWKS endpoint for signature verification and key rotation."""
    keystore = get_keystore()
    return JSONResponse(
        content=keystore.jwks,
        headers={"Cache-Control": "public, max-age=300"},
    )


# --------------------------------------------------------------------------- #
# Authorization Endpoint
# --------------------------------------------------------------------------- #
@router.get("/oauth2/authorize")
async def authorize_get(
    request: Request,
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query(...),
    state: str = Query(...),
    nonce: str = Query(...),
    code_challenge: str = Query(...),
    code_challenge_method: str = Query(...),
    tenant: str = Query(...),
):
    """OIDC Authorization Code Flow with PKCE entry point.
    CRITICAL: Validates client_id and exact redirect_uri FIRST.
    Never redirects if client_id or redirect_uri is invalid (prevents open redirects).
    """
    tenant_slug = tenant.strip().lower()

    async with SessionLocal() as db:
        client = await db.scalar(
            select(OAuthClient).where(OAuthClient.client_id == client_id)
        )
        if client is None:
            return _render_error_page("Unauthorized Client", "The client_id provided is not registered.")

        # Exact match required - no wildcards or loose prefix matching
        if redirect_uri not in client.redirect_uris:
            return _render_error_page(
                "Invalid Redirect URI",
                "The redirect_uri does not exactly match any registered URI for this client.",
            )

        # After client and redirect_uri are vetted, error responses can safely redirect
        if response_type != "code":
            return RedirectResponse(
                f"{redirect_uri}?error=unsupported_response_type&state={state}",
                status_code=status.HTTP_302_FOUND,
            )

        scopes = set(scope.split())
        if "openid" not in scopes:
            return RedirectResponse(
                f"{redirect_uri}?error=invalid_scope&error_description=Scope+must+include+openid&state={state}",
                status_code=status.HTTP_302_FOUND,
            )

        # PKCE S256 mandatory; plain strictly prohibited
        if code_challenge_method != "S256" or not code_challenge:
            return RedirectResponse(
                f"{redirect_uri}?error=invalid_request&error_description=Only+PKCE+S256+is+supported&state={state}",
                status_code=status.HTTP_302_FOUND,
            )

        if not state or not nonce:
            return RedirectResponse(
                f"{redirect_uri}?error=invalid_request&error_description=Missing+state+or+nonce&state={state}",
                status_code=status.HTTP_302_FOUND,
            )

        tenant_obj = await db.scalar(
            select(Tenant).where(Tenant.slug == tenant_slug, Tenant.is_active.is_(True))
        )
        if tenant_obj is None:
            return _render_error_page("Invalid Tenant", f"Tenant '{tenant_slug}' was not found or is inactive.")

        # Bind the validated authorization request to a short-lived CSRF session
        csrf_token = secrets.token_urlsafe(32)
        session_data = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "tenant_id": str(tenant_obj.id),
            "tenant_slug": tenant_obj.slug,
            "tenant_name": tenant_obj.name,
        }
        await redis_client.set(
            f"oidc:auth_req:{csrf_token}", json.dumps(session_data), ex=300
        )

        return _render_login_page(tenant_obj.name, tenant_obj.slug, csrf_token)


@router.post("/oauth2/authorize")
async def authorize_post(
    request: Request,
    csrf_token: Annotated[str, Form()],
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
):
    """Authenticate the user on the authorization page and generate an authorization code."""
    ip = client_ip(request)
    raw_req = await redis_client.get(f"oidc:auth_req:{csrf_token}")
    if not raw_req:
        return _render_error_page(
            "Session Expired",
            "Your login session has expired. Please initiate sign-in again from the client application.",
        )

    auth_req = json.loads(raw_req)
    tenant_slug = auth_req["tenant_slug"]
    email_clean = email.strip().lower()

    await enforce_login_rate_limit(ip, tenant_slug, email_clean)

    async with SessionLocal() as db:
        tenant_id = uuid.UUID(auth_req["tenant_id"])
        tenant = await db.scalar(
            select(Tenant).where(Tenant.id == tenant_id, Tenant.is_active.is_(True))
        )
        user = None
        if tenant is not None:
            user = await db.scalar(
                select(User).where(User.tenant_id == tenant.id, User.email == email_clean)
            )

        # Argon2id timing parity: always run verify_password
        password_ok = await verify_password(
            user.password_hash if user else DUMMY_HASH, password
        )

        if tenant is None or user is None or not password_ok or user.is_suspended:
            if tenant is not None:
                suspended = bool(user and password_ok and user.is_suspended)
                await audit.record_event(
                    db,
                    tenant_id=tenant.id,
                    event_type="auth.login_failed",
                    severity="warning",
                    actor_user_id=user.id if user else None,
                    actor_email=email_clean[:254],
                    ip_address=ip,
                    detail={"reason": "account_suspended" if suspended else "bad_credentials"},
                )
            # Generic error message to prevent account enumeration
            return _render_login_page(
                auth_req["tenant_name"],
                auth_req["tenant_slug"],
                csrf_token,
                error="Invalid tenant, email or password.",
            )

        # Success: consume the CSRF session
        await redis_client.delete(f"oidc:auth_req:{csrf_token}")

        user.last_login_at = utcnow()
        await audit.record_event(
            db,
            tenant_id=tenant.id,
            event_type="auth.login_succeeded",
            severity="info",
            actor_user_id=user.id,
            actor_email=user.email,
            ip_address=ip,
        )

        # Generate authorization code: 32+ random urlsafe bytes
        code = secrets.token_urlsafe(32)
        code_hash = hashlib.sha256(code.encode("ascii")).hexdigest()

        code_data = {
            "client_id": auth_req["client_id"],
            "redirect_uri": auth_req["redirect_uri"],
            "user_id": str(user.id),
            "tenant_id": str(tenant.id),
            "scope": auth_req["scope"],
            "nonce": auth_req["nonce"],
            "code_challenge": auth_req["code_challenge"],
            "auth_time": int(time.time()),
        }
        # Store only the SHA-256 hash of the code in Redis with 60 s TTL
        await redis_client.set(f"oidc:code:{code_hash}", json.dumps(code_data), ex=60)

        redirect_uri = auth_req["redirect_uri"]
        state = auth_req["state"]
        return RedirectResponse(
            f"{redirect_uri}?code={code}&state={state}",
            status_code=status.HTTP_302_FOUND,
        )


# --------------------------------------------------------------------------- #
# Token Endpoint
# --------------------------------------------------------------------------- #
@router.post("/oauth2/token")
async def token_endpoint(
    request: Request,
    grant_type: Annotated[str, Form()],
    code: Annotated[str, Form()],
    redirect_uri: Annotated[str, Form()],
    client_id: Annotated[str, Form()],
    code_verifier: Annotated[str, Form()],
):
    """Exchange authorization code and PKCE verifier for an Access Token and ID Token."""
    ip = client_ip(request)

    if grant_type != "authorization_code":
        return JSONResponse(
            status_code=400,
            content={"error": "unsupported_grant_type", "error_description": "Only authorization_code is supported."},
            headers={"Cache-Control": "no-store"},
        )

    # Validate PKCE verifier character set and length (RFC 7636: 43-128 chars)
    if not PKCE_VERIFIER_REGEX.match(code_verifier):
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_grant", "error_description": "Invalid PKCE code_verifier format."},
            headers={"Cache-Control": "no-store"},
        )

    code_hash = hashlib.sha256(code.encode("ascii")).hexdigest()

    # Atomically fetch and delete the code (Redis GETDEL) -> strictly single use
    raw_code = await redis_client.getdel(f"oidc:code:{code_hash}")

    if raw_code is None:
        # Code replay detection: check if this code was already consumed
        replay_raw = await redis_client.get(f"oidc:consumed:{code_hash}")
        if replay_raw:
            replay_info = json.loads(replay_raw)
            # Attack detected: emit critical audit event and revoke previously issued token
            async with SessionLocal() as db:
                await audit.record_event(
                    db,
                    tenant_id=uuid.UUID(replay_info["tenant_id"]),
                    event_type="oidc.code_replay",
                    severity="critical",
                    actor_user_id=uuid.UUID(replay_info["user_id"]),
                    ip_address=ip,
                    detail={"replayed_code_hash": code_hash[:16]},
                )
            # Revoke the access token that was issued when this code was first used
            if "jti" in replay_info and "exp" in replay_info:
                await revoke_jti(replay_info["jti"], replay_info["exp"])

        return JSONResponse(
            status_code=400,
            content={"error": "invalid_grant", "error_description": "Authorization code is invalid or has expired."},
            headers={"Cache-Control": "no-store"},
        )

    code_payload = json.loads(raw_code)

    # Verify client_id and redirect_uri match what was bound to the code
    if code_payload["client_id"] != client_id:
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_grant", "error_description": "client_id mismatch."},
            headers={"Cache-Control": "no-store"},
        )

    if code_payload["redirect_uri"] != redirect_uri:
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_grant", "error_description": "redirect_uri mismatch."},
            headers={"Cache-Control": "no-store"},
        )

    # Verify PKCE: base64url(sha256(code_verifier)) == code_challenge (constant-time)
    computed_challenge = _b64url_sha256(code_verifier)
    if not hmac.compare_digest(computed_challenge, code_payload["code_challenge"]):
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_grant", "error_description": "PKCE verification failed."},
            headers={"Cache-Control": "no-store"},
        )

    # Load user and tenant to issue fresh tokens
    async with SessionLocal() as db:
        user_id = uuid.UUID(code_payload["user_id"])
        tenant_id = uuid.UUID(code_payload["tenant_id"])
        user = await db.scalar(select(User).where(User.id == user_id, User.tenant_id == tenant_id))
        tenant = await db.scalar(select(Tenant).where(Tenant.id == tenant_id))

        if user is None or tenant is None or user.is_suspended or not tenant.is_active:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_grant", "error_description": "User or tenant is inactive."},
                headers={"Cache-Control": "no-store"},
            )

        access_token, at_claims = issue_access_token(
            user, tenant, scope=code_payload.get("scope", "openid")
        )
        id_token, _ = issue_id_token(
            user,
            tenant,
            client_id=client_id,
            nonce=code_payload["nonce"],
            auth_time=code_payload["auth_time"],
        )

        # Store consumed code record for replay detection (TTL: token lifetime)
        consumed_record = {
            "jti": at_claims["jti"],
            "exp": at_claims["exp"],
            "user_id": str(user.id),
            "tenant_id": str(tenant.id),
        }
        await redis_client.set(
            f"oidc:consumed:{code_hash}",
            json.dumps(consumed_record),
            ex=settings.access_token_ttl_seconds,
        )

        return JSONResponse(
            content={
                "access_token": access_token,
                "id_token": id_token,
                "token_type": "Bearer",
                "expires_in": settings.access_token_ttl_seconds,
            },
            headers={"Cache-Control": "no-store"},
        )


# --------------------------------------------------------------------------- #
# UserInfo Endpoint
# --------------------------------------------------------------------------- #
@router.get("/oauth2/userinfo")
async def userinfo(principal: Principal = Depends(get_principal)) -> dict:
    """OIDC UserInfo endpoint: returns claims verified from the Bearer access token."""
    return {
        "sub": str(principal.user_id),
        "email": principal.email,
        "name": principal.email.split("@")[0],
        "role": principal.role,
        "tenant_id": str(principal.tenant_id),
        "tenant_slug": principal.tenant_slug,
    }
