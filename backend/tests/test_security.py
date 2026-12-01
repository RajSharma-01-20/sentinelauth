"""The properties that make this a *security* project, each with an integration test:
tenant isolation, token revocation, suspension, RBAC, asymmetric signing, throttling.
"""
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import bearer, login, oidc_flow, token_for


async def test_readiness_requires_database_and_redis(client):
    response = await client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


async def test_login_issues_token_bound_to_tenant(client):
    res, _, _ = await oidc_flow(client, "acme-kk", "admin@acme.co.jp")
    assert res.status_code == 200
    access_token = res.json()["access_token"]
    header = jwt.get_unverified_header(access_token)
    assert header["alg"] == "RS256"
    assert "kid" in header

    claims = jwt.decode(access_token, options={"verify_signature": False})
    assert claims["tenant_slug"] == "acme-kk" and claims["role"] == "Admin" and claims["jti"]
    assert claims["token_use"] == "access"


async def test_failures_are_indistinguishable(client):
    wrong_pw = await login(client, "acme-kk", "admin@acme.co.jp", "not-the-password")
    no_user = await login(client, "acme-kk", "nobody@acme.co.jp", "whatever-123")
    assert wrong_pw.status_code == no_user.status_code == 401
    # Both fail with identical generic error message in HTML to prevent enumeration
    assert "Invalid tenant, email or password." in wrong_pw.text
    assert "Invalid tenant, email or password." in no_user.text


async def test_directory_is_tenant_scoped(client):
    acme_token = await token_for(client, "acme-kk", "admin@acme.co.jp")
    globex_token = await token_for(client, "globex-jp", "admin@globex.co.jp")

    acme = (await client.get("/api/users", headers=bearer(acme_token))).json()
    globex = (await client.get("/api/users", headers=bearer(globex_token))).json()

    assert acme and all(u["email"].endswith("@acme.co.jp") for u in acme)
    assert globex and all(u["email"].endswith("@globex.co.jp") for u in globex)


async def test_cannot_suspend_another_tenants_user(client):
    globex_token = await token_for(client, "globex-jp", "admin@globex.co.jp")
    victim = (await client.get("/api/users", headers=bearer(globex_token))).json()[0]
    acme_admin = bearer(await token_for(client, "acme-kk", "admin@acme.co.jp"))

    res = await client.post(f"/api/users/{victim['id']}/suspend", headers=acme_admin)
    assert res.status_code == 404  # 404 not 403: ids can't be probed across tenants


async def test_revoked_token_is_rejected(client):
    token = await token_for(client, "acme-kk", "auditor@acme.co.jp")
    assert (await client.get("/api/users", headers=bearer(token))).status_code == 200
    assert (await client.post("/api/auth/revoke", headers=bearer(token))).status_code == 204

    after = await client.get("/api/users", headers=bearer(token))
    assert after.status_code == 401


async def test_suspension_kills_existing_sessions_and_blocks_login(client):
    from auth import redis_client

    admin = bearer(await token_for(client, "acme-kk", "admin@acme.co.jp"))
    target = next(u for u in (await client.get("/api/users", headers=admin)).json() if u["email"] == "hana.ito@acme.co.jp")

    # Start from known state
    await client.post(f"/api/users/{target['id']}/reinstate", headers=admin)
    await redis_client.delete(f"revoked:user:{target['id']}")
    time.sleep(1.1)

    hana = bearer(await token_for(client, "acme-kk", "hana.ito@acme.co.jp"))
    try:
        assert (await client.post(f"/api/users/{target['id']}/suspend", headers=admin)).status_code == 200
        assert (await client.post("/api/auth/revoke", headers=hana)).status_code == 401  # old token is dead
        assert (await login(client, "acme-kk", "hana.ito@acme.co.jp")).status_code == 401  # login blocked
    finally:
        await client.post(f"/api/users/{target['id']}/reinstate", headers=admin)
        await redis_client.delete(f"revoked:user:{target['id']}")


async def test_rbac_employee_cannot_read_directory_or_audit(client):
    emp = bearer(await token_for(client, "acme-kk", "yuki.mori@acme.co.jp"))
    assert (await client.get("/api/users", headers=emp)).status_code == 403
    assert (await client.get("/api/audit", headers=emp)).status_code == 403


async def test_admin_cannot_suspend_self(client):
    admin = bearer(await token_for(client, "acme-kk", "admin@acme.co.jp"))
    me = next(u for u in (await client.get("/api/users", headers=admin)).json() if u["email"] == "admin@acme.co.jp")
    assert (await client.post(f"/api/users/{me['id']}/suspend", headers=admin)).status_code == 400


async def test_missing_forged_and_unsigned_tokens_are_rejected(client):
    assert (await client.get("/api/users")).status_code == 401

    good = await token_for(client, "acme-kk", "admin@acme.co.jp")
    claims = jwt.decode(good, options={"verify_signature": False})

    # 1. HS256 forgery attempt
    hs256_token = jwt.encode(claims, "symmetric-secret-that-is-at-least-32-bytes!", algorithm="HS256")
    # 2. Unsigned alg=none attempt
    unsigned = jwt.encode(claims, None, algorithm="none")
    # 3. Forged RS256 with an untrusted keypair
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rogue_token = jwt.encode(claims, rogue_key, algorithm="RS256", headers={"kid": "unknown-kid"})
    # 4. Tampered signature bytes
    tampered = good[:-4] + ("AAAA" if not good.endswith("AAAA") else "BBBB")

    for bad in (hs256_token, unsigned, rogue_token, tampered):
        res = await client.get("/api/users", headers=bearer(bad))
        assert res.status_code == 401, f"Token should have been rejected: {bad[:30]}..."


async def test_expired_token_is_rejected(client):
    from config import get_keystore

    good = await token_for(client, "acme-kk", "admin@acme.co.jp")
    claims = jwt.decode(good, options={"verify_signature": False})
    claims["exp"] = int(time.time()) - 5

    keystore = get_keystore()
    expired = jwt.encode(
        claims, keystore.private_key, algorithm="RS256", headers={"kid": keystore.current_kid}
    )
    assert (await client.get("/api/users", headers=bearer(expired))).status_code == 401


async def test_login_is_rate_limited(client):
    for _ in range(10):
        await login(client, "acme-kk", "ratelimit@acme.co.jp", "wrong-password-1")
    blocked = await login(client, "acme-kk", "ratelimit@acme.co.jp", "wrong-password-1")
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers


async def test_audit_events_are_recorded_per_tenant(client):
    await login(client, "acme-kk", "admin@acme.co.jp", "wrong-password-1")
    acme = bearer(await token_for(client, "acme-kk", "auditor@acme.co.jp"))
    events = (await client.get("/api/audit?limit=50", headers=acme)).json()
    assert any(e["event_type"] == "auth.login_failed" for e in events)

    globex = bearer(await token_for(client, "globex-jp", "auditor@globex.co.jp"))
    globex_events = (await client.get("/api/audit?limit=200", headers=globex)).json()
    assert all("acme.co.jp" not in (e["actor_email"] or "") for e in globex_events)
