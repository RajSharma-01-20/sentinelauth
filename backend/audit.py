"""Audit trail: durable write to Postgres + real-time fan-out over Redis
pub/sub + the SSE endpoint the dashboard consumes.

Why Redis pub/sub in the middle? With several API replicas, an event written by
replica A must reach a browser connected to replica B. One channel per tenant
(`audit:{tenant_id}`) also means a stream can only ever receive its own
tenant's events: isolation by construction, not by filtering after the fact.
"""
import asyncio
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth import Principal, get_tenant_db, is_revoked, redis_client, require_roles
from models import AuditLog, RoleName

log = logging.getLogger("sentinelauth.audit")
router = APIRouter(prefix="/api/audit", tags=["audit"])

# Audit data is sensitive: Admins and Auditors only.
reader_dep = require_roles(RoleName.ADMIN, RoleName.AUDITOR)


def channel(tenant_id: uuid.UUID) -> str:
    return f"audit:{tenant_id}"


def serialize(entry: AuditLog) -> dict:
    return {
        "id": str(entry.id),
        "event_type": entry.event_type,
        "severity": entry.severity,
        "actor_email": entry.actor_email,
        "ip_address": entry.ip_address,
        "detail": entry.detail or {},
        "created_at": entry.created_at.isoformat(),
    }


async def record_event(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    event_type: str,
    severity: str = "info",
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    ip_address: str | None = None,
    detail: dict | None = None,
) -> AuditLog:
    """Persist the event (committing the caller's transaction with it) and then
    publish it. Order matters: the database is the source of truth, so we never
    broadcast an event that failed to persist. A pub/sub outage must not break
    the request that caused the event, hence the swallow-and-log below."""
    entry = AuditLog(
        tenant_id=tenant_id, event_type=event_type, severity=severity,
        actor_user_id=actor_user_id, actor_email=actor_email,
        ip_address=ip_address, detail=detail or {},
    )
    db.add(entry)
    await db.commit()
    try:
        await redis_client.publish(channel(tenant_id), json.dumps(serialize(entry)))
    except RedisError:
        log.exception("audit publish failed (event %s is stored)", entry.id)
    return entry


@router.get("")
async def recent_events(
    limit: int = Query(100, ge=1, le=200),
    principal: Principal = Depends(reader_dep),
    db: AsyncSession = Depends(get_tenant_db),
) -> list[dict]:
    """Backfill for the feed before the live stream takes over."""
    rows = await db.scalars(
        select(AuditLog)
        .where(AuditLog.tenant_id == principal.tenant_id)  # explicit, on top of the session filter
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    )
    return [serialize(r) for r in rows]


async def _event_source(request: Request, principal: Principal) -> AsyncIterator[str]:
    pubsub = redis_client.pubsub()
    await pubsub.subscribe(channel(principal.tenant_id))  # tenant from the verified token only
    last_beat = last_check = time.monotonic()
    try:
        yield "retry: 3000\n\n"
        while True:
            if await request.is_disconnected():
                break

            # A stream outlives the request that authorised it, so re-validate
            # periodically: revoking a session must also cut its live feed.
            if time.monotonic() - last_check > 5:
                last_check = time.monotonic()
                try:
                    dead = principal.exp <= time.time() or await is_revoked(
                        principal.jti, str(principal.user_id), principal.iat
                    )
                except RedisError:
                    dead = True  # fail closed
                if dead:
                    yield "event: terminated\ndata: {}\n\n"
                    break

            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if message and message["type"] == "message":
                yield f"event: audit\ndata: {message['data']}\n\n"
                last_beat = time.monotonic()
            elif time.monotonic() - last_beat > 15:
                yield ": keep-alive\n\n"  # comment frame: defeats idle-timeout proxies
                last_beat = time.monotonic()
    except asyncio.CancelledError:
        raise
    finally:
        await pubsub.unsubscribe()
        await pubsub.aclose()


@router.get("/stream")
async def stream(request: Request, principal: Principal = Depends(reader_dep)) -> StreamingResponse:
    # The browser's EventSource cannot send an Authorization header, and putting
    # the JWT in the query string would leak it into proxy/access logs. The
    # frontend therefore reads this stream with fetch() + a bearer header.
    return StreamingResponse(
        _event_source(request, principal),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
