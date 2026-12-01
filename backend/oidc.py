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
from html import escape
import hmac
import json
import logging
import re
import secrets
import time
import uuid
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl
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


def _build_redirect_url(uri: str, **params: str) -> str:
    parts = urlsplit(uri)
    # OAuth response parameters replace any registered URI values of the same
    # name while preserving unrelated application query parameters.
    query = [(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True)
             if key not in params]
    query.extend(params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _redirect_with_params(uri: str, **params: str) -> RedirectResponse:
    return RedirectResponse(_build_redirect_url(uri, **params), status_code=status.HTTP_302_FOUND)


def _b64url_sha256(val: str) -> str:
    digest = hashlib.sha256(val.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _render_error_page(title: str, detail: str, code: int = 400) -> HTMLResponse:
    """Error page shown when client_id or redirect_uri is invalid. MUST NEVER REDIRECT."""
    safe_title = escape(title, quote=True)
    safe_detail = escape(detail, quote=True)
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
    <h1>{safe_title}</h1>
    <p>{safe_detail}</p>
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
    email: str = "",
) -> HTMLResponse:
    """Render the first-party SentinelAuth tenant sign-in experience."""
    tenant_name = escape(tenant_name, quote=True)
    tenant_slug = escape(tenant_slug, quote=True)
    csrf_token = escape(csrf_token, quote=True)
    email = escape(email, quote=True)
    error_html = (
        f'<div class="login-error" role="alert"><span class="error-mark" aria-hidden="true">!</span><span>{escape(error, quote=True)}</span></div>'
        if error
        else ""
    )
    styles = """
      :root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; color: #e8edf3; background: #111a22; }
      * { box-sizing: border-box; }
      body { min-height: 100vh; margin: 0; background-color: #111a22; background-image: linear-gradient(rgba(226,232,240,.025) 1px, transparent 1px), linear-gradient(90deg, rgba(226,232,240,.025) 1px, transparent 1px); background-size: 40px 40px; }
      button, input { font: inherit; }
      .page { width: min(1080px, calc(100% - 48px)); min-height: 100vh; margin: 0 auto; display: flex; flex-direction: column; }
      .topbar { height: 72px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid rgba(160,180,194,.16); }
      .brand { display: flex; align-items: center; gap: 11px; }
      .brand-mark { display: grid; place-items: center; width: 36px; height: 36px; border: 1px solid rgba(115,212,187,.25); border-radius: 8px; color: #83d5be; background: rgba(115,212,187,.06); }
      .brand-mark svg { width: 19px; height: 19px; }
      .brand-name { display: block; color: #f1f5f7; font-size: 14px; font-weight: 650; letter-spacing: -.02em; }
      .brand-caption, .eyebrow { color: #83d5be; font: 600 9px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .15em; text-transform: uppercase; }
      .top-status { display: flex; align-items: center; gap: 9px; color: #9aaab4; font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .06em; }
      .status-dot { width: 7px; height: 7px; border-radius: 50%; background: #73d4bb; }
      .content { flex: 1; display: grid; grid-template-columns: minmax(220px, .9fr) minmax(310px, 1.1fr); align-items: center; gap: clamp(32px, 7vw, 88px); padding: 48px 0; }
      .intro { max-width: 410px; }
      .eyebrow { margin: 0 0 18px; }
      h1 { margin: 0; color: #eff4f6; font-size: clamp(27px, 3.8vw, 42px); line-height: 1.12; letter-spacing: -.045em; font-weight: 620; }
      .intro-copy { max-width: 390px; margin: 17px 0 28px; color: #9aaab4; font-size: 14px; line-height: 1.75; }
      .flow { border-top: 1px solid rgba(160,180,194,.16); }
      .flow-row { min-height: 53px; display: grid; grid-template-columns: 31px 1fr auto; align-items: center; gap: 10px; border-bottom: 1px solid rgba(160,180,194,.13); }
      .flow-number { color: #71828d; font: 10px ui-monospace, SFMono-Regular, Menlo, monospace; }
      .flow-label { color: #d9e2e7; font-size: 12px; }
      .flow-state { color: #83d5be; font: 9px ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .08em; text-transform: uppercase; }
      .login-card { border: 1px solid rgba(160,180,194,.2); border-radius: 9px; background: #17232c; padding: clamp(22px, 3.8vw, 36px); }
      .card-head { margin-bottom: 23px; }
      .card-title { margin: 0; color: #edf3f5; font-size: 21px; line-height: 1.25; letter-spacing: -.03em; font-weight: 600; }
      .card-copy { margin: 8px 0 0; color: #91a1ab; font-size: 12px; line-height: 1.6; }
      .tenant { display: flex; align-items: center; gap: 12px; min-height: 57px; margin-bottom: 22px; padding: 10px 12px; border: 1px solid rgba(160,180,194,.16); border-radius: 6px; background: rgba(9,17,23,.35); }
      .tenant-icon { display: grid; place-items: center; width: 30px; height: 30px; flex: 0 0 auto; color: #83d5be; border: 1px solid rgba(115,212,187,.2); border-radius: 5px; }
      .tenant-icon svg { width: 15px; height: 15px; }
      .tenant-meta { min-width: 0; }
      .tenant-label { display: block; margin-bottom: 3px; color: #748692; font: 9px ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .12em; text-transform: uppercase; }
      .tenant-name { display: block; overflow: hidden; color: #e6edf0; font-size: 12px; font-weight: 550; text-overflow: ellipsis; white-space: nowrap; }
      .tenant-slug { margin-left: auto; flex: 0 0 auto; padding: 4px 6px; border: 1px solid rgba(160,180,194,.14); border-radius: 4px; color: #91a1ab; font: 9px ui-monospace, SFMono-Regular, Menlo, monospace; }
      .field { margin-bottom: 16px; }
      label { display: flex; justify-content: space-between; margin-bottom: 7px; color: #c3cdd2; font-size: 11px; font-weight: 550; }
      .field-hint { color: #6f818c; font: 9px ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 400; }
      input { width: 100%; height: 43px; padding: 0 12px; border: 1px solid #344650; border-radius: 5px; outline: none; background: #0e171e; color: #ecf2f4; font-size: 13px; }
      input::placeholder { color: #657681; }
      input:focus { border-color: #73d4bb; box-shadow: 0 0 0 3px rgba(115,212,187,.09); }
      .login-error { display: flex; align-items: flex-start; gap: 9px; margin: -5px 0 16px; padding: 10px 11px; border: 1px solid rgba(238,130,130,.25); border-radius: 5px; background: rgba(125,40,48,.13); color: #f0aaaa; font-size: 11px; line-height: 1.5; }
      .error-mark { display: grid; place-items: center; width: 16px; height: 16px; flex: 0 0 auto; border: 1px solid rgba(238,130,130,.45); border-radius: 50%; font: 600 10px ui-monospace, monospace; }
      .submit { width: 100%; height: 43px; display: flex; align-items: center; justify-content: space-between; margin-top: 21px; padding: 0 14px; border: 1px solid rgba(115,212,187,.25); border-radius: 5px; background: #73d4bb; color: #10211e; cursor: pointer; font-size: 12px; font-weight: 650; }
      .submit:hover { background: #8ce2cc; }
      .submit:focus-visible { outline: 2px solid #d3fff2; outline-offset: 3px; }
      .submit svg { width: 15px; height: 15px; }
      .security-note { display: flex; justify-content: center; align-items: center; gap: 8px; margin-top: 17px; color: #72838d; font: 9px ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .04em; }
      .security-note svg { width: 13px; height: 13px; color: #83d5be; }
      .footer { display: flex; justify-content: space-between; padding: 15px 0 18px; border-top: 1px solid rgba(160,180,194,.13); color: #657681; font: 9px ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .07em; text-transform: uppercase; }
      @media (max-width: 640px) { .page { width: min(100% - 32px, 440px); } .topbar { height: 62px; } .top-status { font-size: 9px; } .content { grid-template-columns: 1fr; gap: 25px; padding: 32px 0; } .intro { max-width: none; } .intro .eyebrow { margin-bottom: 10px; } h1 { max-width: 360px; font-size: 30px; } .intro-copy { margin: 10px 0 16px; font-size: 12px; } .flow-row { min-height: 43px; } .flow-label { font-size: 11px; } .login-card { padding: 22px; } .footer { gap: 10px; font-size: 8px; } }
      @media (prefers-reduced-motion: reduce) { *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; } }
    """
    html = f"""<!doctype html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8">
  <title>SentinelAuth — Workspace sign-in</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#111a22">
  <style>{styles}</style>
</head>
<body>
  <div class="page">
    <header class="topbar">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
        <span><span class="brand-name">SentinelAuth</span><span class="brand-caption">Identity control plane</span></span>
      </div>
      <div class="top-status"><span class="status-dot" aria-hidden="true"></span>IDENTITY SERVICE READY</div>
    </header>

    <main class="content">
      <section class="intro" aria-labelledby="intro-title">
        <p class="eyebrow">Identity operations / sign-in</p>
        <h1 id="intro-title">Access starts with the right identity.</h1>
        <p class="intro-copy">Authenticate inside your organization’s boundary. SentinelAuth verifies your account before issuing a short-lived session for this workspace.</p>
        <div class="flow" aria-label="Sign-in protections">
          <div class="flow-row"><span class="flow-number">01</span><span class="flow-label">Organization context matched</span><span class="flow-state">Verified</span></div>
          <div class="flow-row"><span class="flow-number">02</span><span class="flow-label">Authorization code protected with PKCE</span><span class="flow-state">S256</span></div>
          <div class="flow-row"><span class="flow-number">03</span><span class="flow-label">Access session lifetime</span><span class="flow-state">15 minutes</span></div>
        </div>
      </section>

      <section class="login-card" aria-labelledby="signin-title">
        <div class="card-head">
          <p class="eyebrow">Workspace authentication</p>
          <h2 class="card-title" id="signin-title">Sign in to continue</h2>
          <p class="card-copy">Use your organization account to access the SentinelAuth console.</p>
        </div>
        <div class="tenant">
          <span class="tenant-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 21h18M5 21V7l7-4 7 4v14M9 9h.01M15 9h.01M9 13h.01M15 13h.01M10 21v-4h4v4"/></svg></span>
          <span class="tenant-meta"><span class="tenant-label">Active organization</span><span class="tenant-name">{tenant_name}</span></span>
          <code class="tenant-slug">{tenant_slug}</code>
        </div>
        {error_html}
        <form method="POST" action="/oauth2/authorize" autocomplete="on">
          <input type="hidden" name="csrf_token" value="{csrf_token}">
          <div class="field">
            <label for="email">Work email <span class="field-hint">ACCOUNT ID</span></label>
            <input type="email" id="email" name="email" value="{email}" placeholder="name@company.com" required autocomplete="username" autofocus>
          </div>
          <div class="field">
            <label for="password">Password <span class="field-hint">PRIVATE</span></label>
            <input type="password" id="password" name="password" placeholder="Enter your password" required autocomplete="current-password">
          </div>
          <button class="submit" type="submit"><span>Authenticate securely</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
        </form>
        <div class="security-note"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3"/></svg>Credentials stay within the verified sign-in flow</div>
      </section>
    </main>

    <footer class="footer"><span>SentinelAuth / Access gateway</span><span>Tenant-bound · PKCE protected</span></footer>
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
            "scopes_supported": ["openid", "profile", "email", "roles"],
            "claims_supported": ["sub", "email", "name", "role", "tenant_id", "tenant_slug", "tenant_name"],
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
            return _redirect_with_params(redirect_uri, error="unsupported_response_type", state=state)

        scopes = set(scope.split())
        if "openid" not in scopes or not scopes.issubset(set(client.allowed_scopes or [])):
            return _redirect_with_params(redirect_uri, error="invalid_scope",
                                         error_description="Requested scope is not allowed", state=state)

        # PKCE S256 mandatory; plain strictly prohibited
        if code_challenge_method != "S256" or not code_challenge:
            return _redirect_with_params(redirect_uri, error="invalid_request",
                                         error_description="Only PKCE S256 is supported", state=state)

        if not state or not nonce:
            return _redirect_with_params(redirect_uri, error="invalid_request",
                                         error_description="Missing state or nonce", state=state)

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
                email=email_clean,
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
            _build_redirect_url(redirect_uri, code=code, state=state),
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
            scope=code_payload.get("scope", "openid"),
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
    """Return only the user claims authorized by the access token's scopes."""
    scopes = set(principal.scope.split())
    claims = {"sub": str(principal.user_id)}
    if "email" in scopes and principal.email:
        claims["email"] = principal.email
    if "profile" in scopes:
        claims.update({"name": principal.name,
                       "tenant_id": str(principal.tenant_id),
                       "tenant_slug": principal.tenant_slug,
                       "tenant_name": principal.tenant_name})
    if "roles" in scopes and principal.role:
        claims["role"] = principal.role
    return claims
