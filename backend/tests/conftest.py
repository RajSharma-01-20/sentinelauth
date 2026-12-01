"""Integration test setup with real PostgreSQL, Redis, and RSA keypair fixtures."""
import base64
import hashlib
import os
import re
import secrets
import sys
import tempfile
import urllib.parse
from pathlib import Path

# Add backend directory to sys.path so tests can import application modules
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Setup environment variables before importing application modules
TEST_DIR = Path(__file__).parent
KEYS_DIR = Path(tempfile.gettempdir()) / "sentinelauth_test_keys"
KEYS_DIR.mkdir(exist_ok=True)
TEST_PRIV_KEY = KEYS_DIR / "jwt_test_private.pem"
TEST_PUB_KEY = KEYS_DIR / "jwt_test_public.pem"

if not TEST_PRIV_KEY.is_file():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    TEST_PRIV_KEY.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    TEST_PUB_KEY.write_bytes(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinelauth_test")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ["JWT_PRIVATE_KEY_PATH"] = str(TEST_PRIV_KEY)
os.environ.setdefault("SEED_DEMO_DATA", "true")
os.environ.setdefault("DEMO_PASSWORD", "demo-password-123")

import pytest_asyncio
from httpx import ASGITransport, AsyncClient

PASSWORD = os.environ["DEMO_PASSWORD"]
CLIENT_ID = "sentinelauth-console"
REDIRECT_URI = "http://localhost:8080/callback"


def generate_pkce() -> tuple[str, str]:
    """Generate RFC 7636 code_verifier and S256 code_challenge."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


@pytest_asyncio.fixture(scope="session")
async def client():
    from models import Base, engine
    from main import app

    # Tests initialize their isolated test database directly; runtime startup
    # uses Alembic migrations and never calls create_all.
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            yield c


@pytest_asyncio.fixture(autouse=True)
async def _reset_rate_limits(client):
    from auth import redis_client

    async for key in redis_client.scan_iter("rl:*"):
        await redis_client.delete(key)
    async for key in redis_client.scan_iter("oidc:*"):
        await redis_client.delete(key)


async def oidc_flow(
    client,
    tenant: str,
    email: str,
    password: str = PASSWORD,
    client_id: str = CLIENT_ID,
    redirect_uri: str = REDIRECT_URI,
    code_verifier: str | None = None,
    code_challenge: str | None = None,
    code_challenge_method: str = "S256",
    state: str | None = None,
    nonce: str | None = None,
    scope: str = "openid profile email roles",
):
    """Execute the full OIDC Authorization Code Flow with PKCE programmatically."""
    if not code_verifier or not code_challenge:
        cv, cc = generate_pkce()
        code_verifier = code_verifier or cv
        code_challenge = code_challenge or cc
    state = state or secrets.token_urlsafe(16)
    nonce = nonce or secrets.token_urlsafe(16)

    # 1. GET /oauth2/authorize
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "tenant": tenant,
    }
    get_res = await client.get("/oauth2/authorize", params=params)
    if get_res.status_code != 200:
        return get_res, None, None

    # 2. Extract CSRF token from HTML form
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', get_res.text)
    assert match, "csrf_token not found in login page"
    csrf_token = match.group(1)

    # 3. POST /oauth2/authorize
    post_res = await client.post(
        "/oauth2/authorize",
        data={"csrf_token": csrf_token, "email": email, "password": password},
        follow_redirects=False,
    )
    if post_res.status_code != 302:
        return post_res, None, None

    location = post_res.headers.get("location", "")
    parsed = urllib.parse.urlparse(location)
    query = urllib.parse.parse_qs(parsed.query)
    if "code" not in query:
        return post_res, None, None
    code = query["code"][0]

    # 4. POST /oauth2/token
    token_res = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": code_verifier,
        },
    )
    return token_res, post_res, code


async def login(client, tenant: str, email: str, password: str = PASSWORD):
    """Authenticate through the authorization login page (for failure & rate-limit tests)."""
    _, cc = generate_pkce()
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "s1",
        "nonce": "n1",
        "code_challenge": cc,
        "code_challenge_method": "S256",
        "tenant": tenant,
    }
    get_res = await client.get("/oauth2/authorize", params=params)
    if get_res.status_code != 200:
        return get_res

    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', get_res.text)
    csrf_token = match.group(1) if match else "invalid"

    return await client.post(
        "/oauth2/authorize",
        data={"csrf_token": csrf_token, "email": email, "password": password},
        follow_redirects=False,
    )


async def token_for(client, tenant: str, email: str) -> str:
    """Helper returning a valid RS256 access token via the full OIDC PKCE flow."""
    token_res, _, _ = await oidc_flow(client, tenant, email)
    assert token_res.status_code == 200, token_res.text
    return token_res.json()["access_token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
