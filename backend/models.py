"""Multi-tenant RBAC schema + automatic tenant isolation.

Isolation is enforced in three independent layers (defense in depth):
  1. Schema:   every tenant-owned table has a NOT NULL tenant_id FK, and the
               audit_logs -> users link is a *composite* FK, so a log row can
               never point at a user from a different tenant.
  2. ORM:      sessions created via `tenant_session()` get a global filter that
               injects `tenant_id = :tid` into every SELECT/UPDATE/DELETE of
               any TenantOwned model, plus a write guard on flush.
  3. Queries:  route handlers *also* add explicit `tenant_id ==` predicates, so
               a refactor that drops the session filter doesn't silently leak.
"""
import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, ForeignKeyConstraint, Index, String,
    UniqueConstraint, event,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import (
    DeclarativeBase, Mapped, ORMExecuteState, Session, declared_attr,
    mapped_column, relationship, with_loader_criteria,
)

from config import get_settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RoleName(enum.StrEnum):
    ADMIN = "Admin"
    AUDITOR = "Auditor"
    EMPLOYEE = "Employee"


class Base(DeclarativeBase):
    pass


class TenantOwned:
    """Mixin marking a table as tenant-scoped. The ORM filter keys off this."""

    @declared_attr
    def tenant_id(cls) -> Mapped[uuid.UUID]:
        return mapped_column(
            ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
        )


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(63), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Role(Base):
    """Global role catalogue (Admin / Auditor / Employee). Assignment is per user."""
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True)


class OAuthClient(Base):
    """Registered OpenID Connect relying party clients."""
    __tablename__ = "oauth_clients"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    client_id: Mapped[str] = mapped_column(String(63), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    redirect_uris: Mapped[list[str]] = mapped_column(JSONB, default=list)  # exact-match list
    is_public: Mapped[bool] = mapped_column(Boolean, default=True)         # PKCE mandatory
    allowed_scopes: Mapped[list[str]] = mapped_column(
        JSONB, default=lambda: ["openid", "profile", "email"]
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(TenantOwned, Base):
    __tablename__ = "users"
    __table_args__ = (
        # Same email may exist in two tenants, never twice in one.
        UniqueConstraint("tenant_id", "email", name="uq_users_tenant_email"),
        # Target for the composite FK from audit_logs.
        UniqueConstraint("tenant_id", "id", name="uq_users_tenant_id_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(254))
    display_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(255))  # argon2id, never plaintext
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    is_suspended: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Joined-eager: async sessions cannot lazy-load.
    role: Mapped[Role] = relationship(lazy="joined")


class AuditLog(TenantOwned, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        # (tenant_id, actor_user_id) must match a user *in the same tenant*.
        # No ON DELETE action on purpose: users with history are suspended,
        # never hard-deleted, so the audit trail stays intact.
        ForeignKeyConstraint(
            ["tenant_id", "actor_user_id"], ["users.tenant_id", "users.id"],
            name="fk_audit_actor_same_tenant",
        ),
        Index("ix_audit_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(254))
    event_type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))  # info | warning | critical
    ip_address: Mapped[str | None] = mapped_column(String(45))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)  # never store secrets here
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- #
# Engine, sessions, and the automatic tenant filter
# --------------------------------------------------------------------------- #
_settings = get_settings()
engine = create_async_engine(_settings.database_url, pool_pre_ping=True, pool_size=10)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class TenantIsolationError(RuntimeError):
    """Raised when code tries to write a row into a tenant other than its own."""


def tenant_session(tenant_id: uuid.UUID) -> AsyncSession:
    """Session pinned to one tenant. `tenant_id` must come from the verified
    JWT (see auth.get_principal), never from a request body, path or query."""
    session = SessionLocal()
    session.sync_session.info["tenant_id"] = tenant_id
    return session


@event.listens_for(Session, "do_orm_execute")
def _apply_tenant_filter(state: ORMExecuteState) -> None:
    tenant_id = state.session.info.get("tenant_id")
    if tenant_id is None:
        return  # unscoped session (login / startup seeding only)
    if state.is_column_load or state.is_relationship_load:
        return
    if state.is_select or state.is_update or state.is_delete:
        state.statement = state.statement.options(
            with_loader_criteria(
                TenantOwned,
                lambda cls: cls.tenant_id == tenant_id,
                include_aliases=True,
            )
        )


@event.listens_for(Session, "before_flush")
def _guard_tenant_writes(session: Session, flush_context, instances) -> None:
    tenant_id = session.info.get("tenant_id")
    if tenant_id is None:
        return
    for obj in session.new:
        if isinstance(obj, TenantOwned):
            if obj.tenant_id is None:
                obj.tenant_id = tenant_id          # convenience default
            elif obj.tenant_id != tenant_id:
                raise TenantIsolationError("cross-tenant insert blocked")
    for obj in session.dirty:
        if isinstance(obj, TenantOwned) and obj.tenant_id != tenant_id:
            raise TenantIsolationError("cross-tenant update blocked")
