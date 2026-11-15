"""Integration tests for OIDC Provider: Discovery, JWKS, Authorization Code Flow,
PKCE (S256), Key Rotation, Replay Detection, and UserInfo.
"""
import base64
import hashlib
import json
import secrets
import urllib.parse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import CLIENT_ID, REDIRECT_URI, bearer, generate_pkce, oidc_flow, token_for


async def test_discovery_endpoint(client):
    res = await client.get("/.well-known/openid-configuration")
    assert res.status_code == 200
    data = res.json()

    assert "issuer" in data
    assert data["authorization_endpoint"].endswith("/oauth2/authorize")
    assert data["token_endpoint"].endswith("/oauth2/token")
    assert data["jwks_uri"].endswith("/.well-known/jwks.json")
    assert data["userinfo_endpoint"].endswith("/oauth2/userinfo")

    assert data["response_types_supported"] == ["code"]
    assert data["grant_types_supported"] == ["authorization_code"]
    # Only PKCE S256 allowed (plain method is forbidden)
    assert data["code_challenge_methods_supported"] == ["S256"]
    assert data["id_token_signing_alg_values_supported"] == ["RS256"]
    assert "openid" in data["scopes_supported"]


async def test_jwks_endpoint_and_token_verification(client):
    res = await client.get("/.well-known/jwks.json")
    assert res.status_code == 200
    assert "public, max-age=300" in res.headers.get("cache-control", "")

    jwks = res.json()
    assert "keys" in jwks
    assert len(jwks["keys"]) >= 1

    key_entry = jwks["keys"][0]
    assert key_entry["kty"] == "RSA"
    assert key_entry["use"] == "sig"
    assert key_entry["alg"] == "RS256"
    assert "n" in key_entry and "e" in key_entry and "kid" in key_entry

    # Token issued must have matching kid in header
    token = await token_for(client, "acme-kk", "admin@acme.co.jp")
    header = jwt.get_unverified_header(token)
    assert header["kid"] == key_entry["kid"]


async def test_key_rotation(client, monkeypatch):
    """A token signed by the previous RSA key verifies as long as its public key is in JWKS."""
    from config import get_keystore
    from keys import KeyStore, compute_jwk_thumbprint, rsa_to_jwk

    # Generate a 'previous' RSA key
    prev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    prev_pub = prev_key.public_key()
    prev_kid = compute_jwk_thumbprint(prev_pub)

    current_ks = get_keystore()
    keys_list = [
        rsa_to_jwk(current_ks.current_pub, current_ks.current_kid),
        rsa_to_jwk(prev_pub, prev_kid),
    ]

    rotation_ks = KeyStore(
        private_key=current_ks.private_key,
        current_kid=current_ks.current_kid,
        current_pub=current_ks.current_pub,
        previous_pub=prev_pub,
        previous_kid=prev_kid,
        jwks={"keys": keys_list},
    )

    monkeypatch.setattr("auth.get_keystore", lambda: rotation_ks)

    # Sign a token with the PREVIOUS key
    claims = {
        "iss": "http://localhost:8080",
        "aud": "sentinelauth-api",
        "sub": "b85a6080-a9a7-4c14-af2b-d81b62aedd6a",
        "tid": "11111111-1111-1111-1111-111111111111",
        "role": "Admin",
        "jti": secrets.token_hex(16),
        "iat": int(__import__("time").time()),
        "exp": int(__import__("time").time()) + 900,
        "token_use": "access",
    }
    prev_token = jwt.encode(claims, prev_key, algorithm="RS256", headers={"kid": prev_kid})

    # decode_token must accept the previous key
    from auth import decode_token

    decoded = decode_token(prev_token)
    assert decoded["sub"] == claims["sub"]


async def test_authorize_rejects_invalid_client(client):
    _, cc = generate_pkce()
    params = {
        "response_type": "code",
        "client_id": "unregistered-client",
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "s1",
        "nonce": "n1",
        "code_challenge": cc,
        "code_challenge_method": "S256",
        "tenant": "acme-kk",
    }
    # MUST return 400 error page, NOT redirect
    res = await client.get("/oauth2/authorize", params=params)
    assert res.status_code == 400
    assert "Unauthorized Client" in res.text


async def test_authorize_rejects_unregistered_redirect_uri(client):
    _, cc = generate_pkce()
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": "https://attacker.com/evil-callback",
        "scope": "openid",
        "state": "s1",
        "nonce": "n1",
        "code_challenge": cc,
        "code_challenge_method": "S256",
        "tenant": "acme-kk",
    }
    # MUST return 400 error page, NEVER open redirect
    res = await client.get("/oauth2/authorize", params=params)
    assert res.status_code == 400
    assert "Invalid Redirect URI" in res.text


async def test_authorize_rejects_plain_pkce_and_missing_params(client):
    _, cc = generate_pkce()
    base_params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "s1",
        "nonce": "n1",
        "code_challenge": cc,
        "code_challenge_method": "S256",
        "tenant": "acme-kk",
    }

    # 1. Plain PKCE method rejected
    plain_params = dict(base_params, code_challenge_method="plain")
    res_plain = await client.get("/oauth2/authorize", params=plain_params, follow_redirects=False)
    assert res_plain.status_code == 302
    assert "error=invalid_request" in res_plain.headers["location"]

    # 2. Scope missing 'openid'
    no_oidc = dict(base_params, scope="profile email")
    res_no_oidc = await client.get("/oauth2/authorize", params=no_oidc, follow_redirects=False)
    assert res_no_oidc.status_code == 302
    assert "error=invalid_scope" in res_no_oidc.headers["location"]


async def test_authorize_rejects_unknown_tenant(client):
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
        "tenant": "no-such-tenant-exists",
    }
    res = await client.get("/oauth2/authorize", params=params)
    assert res.status_code == 400
    assert "Invalid Tenant" in res.text


async def test_token_endpoint_pkce_verification(client):
    verifier, challenge = generate_pkce()
    token_res, _, _ = await oidc_flow(
        client,
        tenant="acme-kk",
        email="admin@acme.co.jp",
        code_verifier="wrong-verifier-that-does-not-match-challenge-1234567890",
        code_challenge=challenge,
    )
    assert token_res.status_code == 400
    assert token_res.json()["error"] == "invalid_grant"


async def test_token_endpoint_single_use_and_replay_detection(client):
    verifier, challenge = generate_pkce()
    token_res, _, code = await oidc_flow(
        client,
        tenant="acme-kk",
        email="admin@acme.co.jp",
        code_verifier=verifier,
        code_challenge=challenge,
    )
    assert token_res.status_code == 200
    first_access_token = token_res.json()["access_token"]

    # Verify first token works
    assert (await client.get("/api/users", headers=bearer(first_access_token))).status_code == 200

    # REPLAY ATTACK: Try using the exact same code a second time
    replay_res = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "code_verifier": verifier,
        },
    )
    assert replay_res.status_code == 400
    assert replay_res.json()["error"] == "invalid_grant"

    # Replay detection MUST immediately revoke the first issued token
    assert (await client.get("/api/users", headers=bearer(first_access_token))).status_code == 401

    # Check that a critical audit event was emitted for the code replay
    admin_token = await token_for(client, "acme-kk", "auditor@acme.co.jp")
    events = (await client.get("/api/audit?limit=20", headers=bearer(admin_token))).json()
    assert any(e["event_type"] == "oidc.code_replay" and e["severity"] == "critical" for e in events)


async def test_id_token_and_access_token_distinction(client):
    nonce_val = "test-client-nonce-999"
    token_res, _, _ = await oidc_flow(
        client,
        tenant="acme-kk",
        email="admin@acme.co.jp",
        nonce=nonce_val,
    )
    assert token_res.status_code == 200
    data = token_res.json()
    access_token = data["access_token"]
    id_token = data["id_token"]

    id_claims = jwt.decode(id_token, options={"verify_signature": False})
    at_claims = jwt.decode(access_token, options={"verify_signature": False})

    # ID Token aud must be client_id; Access Token aud must be API resource
    assert id_claims["aud"] == CLIENT_ID
    assert at_claims["aud"] == "sentinelauth-api"
    assert id_claims["nonce"] == nonce_val

    # CRITICAL: An ID token must NEVER be accepted as an access token
    res = await client.get("/api/users", headers=bearer(id_token))
    assert res.status_code == 401
