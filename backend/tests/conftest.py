"""Integration tests run against a real PostgreSQL and Redis (CI provides both
as service containers). Locally: `docker compose up -d postgres redis` is enough
if you point these variables at them."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinelauth_test")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("JWT_SECRET", "test-only-secret-that-is-at-least-32-chars")
os.environ.setdefault("SEED_DEMO_DATA", "true")
os.environ.setdefault("DEMO_PASSWORD", "demo-password-123")

import pytest_asyncio
from httpx import ASGITransport, AsyncClient

PASSWORD = os.environ["DEMO_PASSWORD"]


@pytest_asyncio.fixture(scope="session")
async def client():
    from main import app

    # ASGITransport does not run lifespan, so do it explicitly (creates tables, seeds demo tenants).
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            yield c


@pytest_asyncio.fixture(autouse=True)
async def _reset_rate_limits(client):
    from auth import redis_client

    async for key in redis_client.scan_iter("rl:*"):
        await redis_client.delete(key)


async def login(client, tenant: str, email: str, password: str = PASSWORD):
    return await client.post("/api/auth/token", json={"tenant": tenant, "email": email, "password": password})


async def token_for(client, tenant: str, email: str) -> str:
    res = await login(client, tenant, email)
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
