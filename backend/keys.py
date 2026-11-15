"""RSA key management for RS256 signing and JWKS key rotation (RFC 7638).

Security properties:
  - Private key must be RSA >= 2048 bits; rejects EC or weak RSA (<2048).
  - Key IDs (kid) are computed as canonical RFC 7638 SHA-256 JWK thumbprints.
  - Supports key rotation: current private key signs new tokens; previous
    public key remains in JWKS and can verify non-expired tokens during rotation.
"""
import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey


def int_to_b64url(val: int) -> str:
    """Encode an integer as an unsigned big-endian base64url string without padding."""
    length = (val.bit_length() + 7) // 8
    raw = val.to_bytes(length, byteorder="big")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def compute_jwk_thumbprint(pub: RSAPublicKey) -> str:
    """RFC 7638 SHA-256 thumbprint for an RSA public key.
    Canonical members in lexicographical order: {"e": ..., "kty": "RSA", "n": ...}
    """
    nums = pub.public_numbers()
    canonical = json.dumps(
        {
            "e": int_to_b64url(nums.e),
            "kty": "RSA",
            "n": int_to_b64url(nums.n),
        },
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def rsa_to_jwk(pub: RSAPublicKey, kid: str) -> dict:
    """Export an RSA public key as a standard JWK dictionary for JWKS."""
    nums = pub.public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": int_to_b64url(nums.n),
        "e": int_to_b64url(nums.e),
    }


@dataclass(frozen=True)
class KeyStore:
    private_key: RSAPrivateKey
    current_kid: str
    current_pub: RSAPublicKey
    previous_pub: RSAPublicKey | None
    previous_kid: str | None
    jwks: dict

    def get_public_key_by_kid(self, kid: str) -> RSAPublicKey | None:
        if kid == self.current_kid:
            return self.current_pub
        if self.previous_kid and kid == self.previous_kid:
            return self.previous_pub
        return None


def load_keystore(
    private_key_path: str, previous_public_key_path: str | None = None
) -> KeyStore:
    priv_file = Path(private_key_path)
    if not priv_file.is_file():
        raise RuntimeError(
            f"JWT private key not found at '{private_key_path}'. "
            "Generate one using scripts/generate_keys.sh."
        )

    priv_pem = priv_file.read_bytes()
    try:
        private_key = serialization.load_pem_private_key(priv_pem, password=None)
    except Exception as exc:
        raise ValueError(f"Failed to load PEM private key from {private_key_path}: {exc}") from exc

    if not isinstance(private_key, RSAPrivateKey):
        raise ValueError("JWT_PRIVATE_KEY must be an RSA private key.")
    if private_key.key_size < 2048:
        raise ValueError(
            f"RSA key size must be at least 2048 bits (found {private_key.key_size})."
        )

    current_pub = private_key.public_key()
    current_kid = compute_jwk_thumbprint(current_pub)
    keys_list = [rsa_to_jwk(current_pub, current_kid)]

    previous_pub: RSAPublicKey | None = None
    previous_kid: str | None = None

    if previous_public_key_path:
        prev_file = Path(previous_public_key_path)
        if prev_file.is_file():
            prev_pem = prev_file.read_bytes()
            prev_loaded = serialization.load_pem_public_key(prev_pem)
            if not isinstance(prev_loaded, RSAPublicKey):
                raise ValueError("JWT_PREVIOUS_PUBLIC_KEY must be an RSA public key.")
            if prev_loaded.key_size < 2048:
                raise ValueError(
                    f"Previous RSA key size must be at least 2048 bits (found {prev_loaded.key_size})."
                )
            previous_pub = prev_loaded
            previous_kid = compute_jwk_thumbprint(previous_pub)
            keys_list.append(rsa_to_jwk(previous_pub, previous_kid))

    return KeyStore(
        private_key=private_key,
        current_kid=current_kid,
        current_pub=current_pub,
        previous_pub=previous_pub,
        previous_kid=previous_kid,
        jwks={"keys": keys_list},
    )

