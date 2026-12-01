"""Cross-platform RSA keypair generator for SentinelAuth RS256 token signing.

Uses the cryptography library (already installed in requirements.txt) to generate
a 2048-bit RSA keypair without requiring OpenSSL CLI.
"""
from pathlib import Path
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEYS_DIR = Path(__file__).resolve().parent.parent / "keys"
KEYS_DIR.mkdir(exist_ok=True)

priv_path = KEYS_DIR / "jwt_private.pem"
pub_path = KEYS_DIR / "jwt_public.pem"

if priv_path.exists():
    print(f"Private key already exists at: {priv_path}")
    print("Delete it if you wish to generate a new keypair.")
else:
    print(f"Generating 2048-bit RSA keypair in {KEYS_DIR}...")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    if os.name != "nt":
        os.chmod(priv_path, 0o600)
    pub_path.write_bytes(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    print(f"Created: {priv_path}")
    print(f"Created: {pub_path}")

