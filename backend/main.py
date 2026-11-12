"""SentinelAuth API: wires settings, DB, Redis, middleware and routes together."""
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import audit
from auth import (
    DUMMY_HASH, Principal, RevocationMiddleware, enforce_login_rate_limit, get_principal,
    get_tenant_db, hash_password, issue_access_token, redis_client, require_roles,
    revoke_jti, revoke_user_sessions, verify_password,
)
from config import get_settings
from models import Base, Role, RoleName, SessionLocal, Tenant, User, engine, utcnow

settings = get_settings()
log = logging.getLogger("sentinelauth")


# ------------------------------ schemas ------------------------------------ #
class LoginRequest(BaseModel):
    tenant: str = Field(min_length=1, max_length=63)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)  # cap length: argon2 DoS guard


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserOut(BaseModel):
    id: UUID
    email: str
    display_name: str
    role: str
    tenant: str
    is_suspended: bool
    last_login_at: datetime | None


def user_out(u: User, tenant_slug: str) -> UserOut:
    return UserOut(
        id=u.id, email=u.email, display_name=u.display_name, role=u.role.name,
        tenant=tenant_slug, is_suspended=u.is_suspended, last_login_at=u.last_login_at,
    )


# ------------------------------ startup ------------------------------------ #
async def seed_roles(db: AsyncSession) -> dict[str, Role]:
    existing = {r.name: r for r in await db.scalars(select(Role))}
    for name in RoleName:
        if name.value not in existing:
            role = Role(name=name.value)
            db.add(role)
            existing[name.value] = role
    await db.commit()
    return existing


async def seed_demo(db: AsyncSession, roles: dict[str, Role]) -> None:
    """Two tenants so tenant isolation is visible straight away. DEV ONLY."""
    password = settings.demo_password.get_secret_value()
    if len(password) < 12:
        raise RuntimeError("SEED_DEMO_DATA needs DEMO_PASSWORD with 12+ characters")
    demo = {
        ("acme-kk", "Acme Holdings K.K."): [
            ("admin@acme.co.jp", "Aiko Tanaka", "Admin"),
            ("auditor@acme.co.jp", "Kenji Sato", "Auditor"),
            ("yuki.mori@acme.co.jp", "Yuki Mori", "Employee"),
            ("hana.ito@acme.co.jp", "Hana Ito", "Employee"),
        ],
        ("globex-jp", "Globex Japan Co., Ltd."): [
            ("admin@globex.co.jp", "Ren Kobayashi", "Admin"),
            ("auditor@globex.co.jp", "Sora Nakamura", "Auditor"),
            ("daiki.abe@globex.co.jp", "Daiki Abe", "Employee"),
        ],
    }
    for (slug, name), users in demo.items():
        if await db.scalar(select(Tenant).where(Tenant.slug == slug)):
            continue
        tenant = Tenant(slug=slug, name=name)
        db.add(tenant)
        await db.flush()
        for email, display, role in users:
            db.add(User(
                tenant_id=tenant.id, email=email, display_name=display,
                password_hash=hash_password(password), role_id=roles[role].id,
            ))
    await db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    # create_all keeps the demo self-contained; use Alembic migrations in production.
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as db:
        roles = await seed_roles(db)
        if settings.seed_demo_data:
            await seed_demo(db, roles)
    yield
    await redis_client.aclose()
    await engine.dispose()


app = FastAPI(
    title="SentinelAuth", lifespan=lifespan,
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url=None, openapi_url="/openapi.json" if settings.enable_docs else None,
)
app.add_middleware(RevocationMiddleware)  # Redis blocklist gate for every /api/* route


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.get("/healthz", include_in_schema=False)
async def healthz() -> dict:
    return {"status": "ok"}


# ------------------------------ auth routes -------------------------------- #
@app.post("/api/auth/token", response_model=TokenResponse)
async def issue_token(body: LoginRequest, request: Request) -> TokenResponse:
    ip = client_ip(request)
    tenant_slug, email = body.tenant.strip().lower(), body.email.strip().lower()
    await enforce_login_rate_limit(ip, tenant_slug, email)

    async with SessionLocal() as db:  # unscoped: the tenant isn't known until we look it up
        tenant = await db.scalar(
            select(Tenant).where(Tenant.slug == tenant_slug, Tenant.is_active.is_(True))
        )
        user = None
        if tenant is not None:
            user = await db.scalar(
                select(User).where(User.tenant_id == tenant.id, User.email == email)
            )
        # Always run a hash verification, even for unknown accounts (timing parity).
        password_ok = await verify_password(user.password_hash if user else DUMMY_HASH, body.password)

        if tenant is None or user is None or not password_ok or user.is_suspended:
            if tenant is not None:  # can only attribute the event to a tenant that exists
                suspended = bool(user and password_ok and user.is_suspended)
                await audit.record_event(
                    db, tenant_id=tenant.id, event_type="auth.login_failed", severity="warning",
                    actor_user_id=user.id if user else None, actor_email=email[:254], ip_address=ip,
                    detail={"reason": "account_suspended" if suspended else "bad_credentials"},
                )
            # Identical response for every failure cause: no account enumeration.
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid tenant, email or password.")

        user.last_login_at = utcnow()
        token, _ = issue_access_token(user, tenant)
        await audit.record_event(
            db, tenant_id=tenant.id, event_type="auth.login_succeeded", severity="info",
            actor_user_id=user.id, actor_email=user.email, ip_address=ip,
        )
    return TokenResponse(access_token=token, expires_in=settings.access_token_ttl_seconds)


@app.post("/api/auth/revoke", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_current_session(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_tenant_db),
) -> Response:
    """Revoke the caller's own token: its JTI goes on the Redis blocklist, and
    RevocationMiddleware answers 401 to it from then on."""
    await revoke_jti(principal.jti, principal.exp)
    await audit.record_event(
        db, tenant_id=principal.tenant_id, event_type="token.revoked", severity="warning",
        actor_user_id=principal.user_id, actor_email=principal.email,
        ip_address=client_ip(request), detail={"jti": principal.jti},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ------------------------------ directory routes --------------------------- #
@app.get("/api/users", response_model=list[UserOut])
async def list_users(
    principal: Principal = Depends(require_roles(RoleName.ADMIN, RoleName.AUDITOR)),
    db: AsyncSession = Depends(get_tenant_db),
) -> list[UserOut]:
    rows = await db.scalars(
        select(User).where(User.tenant_id == principal.tenant_id).order_by(User.display_name)
    )
    return [user_out(u, principal.tenant_slug) for u in rows]


async def _set_suspended(
    user_id: UUID, suspended: bool, request: Request, principal: Principal, db: AsyncSession
) -> UserOut:
    # Scoped by tenant twice (explicit predicate + session filter). Another
    # tenant's user id yields 404, not 403, so ids can't be probed across tenants.
    user = await db.scalar(
        select(User).where(User.id == user_id, User.tenant_id == principal.tenant_id)
    )
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    if user.id == principal.user_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You can't change your own account status.")

    user.is_suspended = suspended
    if suspended:
        # Revoke first: if the commit below fails the user merely has to sign in
        # again, whereas the reverse order could leave a suspended user with live tokens.
        await revoke_user_sessions(user.id)
    await audit.record_event(
        db, tenant_id=principal.tenant_id,
        event_type="user.suspended" if suspended else "user.reinstated",
        severity="warning" if suspended else "info",
        actor_user_id=principal.user_id, actor_email=principal.email,
        ip_address=client_ip(request), detail={"target": user.email},
    )
    return user_out(user, principal.tenant_slug)


@app.post("/api/users/{user_id}/suspend", response_model=UserOut)
async def suspend_user(
    user_id: UUID, request: Request,
    principal: Principal = Depends(require_roles(RoleName.ADMIN)),
    db: AsyncSession = Depends(get_tenant_db),
) -> UserOut:
    return await _set_suspended(user_id, True, request, principal, db)


@app.post("/api/users/{user_id}/reinstate", response_model=UserOut)
async def reinstate_user(
    user_id: UUID, request: Request,
    principal: Principal = Depends(require_roles(RoleName.ADMIN)),
    db: AsyncSession = Depends(get_tenant_db),
) -> UserOut:
    return await _set_suspended(user_id, False, request, principal, db)


app.include_router(audit.router)
