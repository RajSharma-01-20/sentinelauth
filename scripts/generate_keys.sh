#!/usr/bin/env bash
# Generate a 2048-bit RSA keypair for SentinelAuth OIDC token signing (RS256).
# Keys are written to the keys/ directory. Never commit private keys to git.
set -euo pipefail

KEY_DIR="${1:-keys}"
mkdir -p "$KEY_DIR"

PRIV_KEY="$KEY_DIR/jwt_private.pem"
PUB_KEY="$KEY_DIR/jwt_public.pem"

if [ -f "$PRIV_KEY" ]; then
    echo "Private key already exists at $PRIV_KEY. Overwrite? (y/N)"
    read -r response
    if [[ ! "$response" =~ ^[Yy]$ ]]; then
        echo "Aborted."
        exit 0
    fi
fi

echo "Generating 2048-bit RSA private key..."
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$PRIV_KEY"
chmod 600 "$PRIV_KEY"

echo "Extracting public key..."
openssl rsa -pubout -in "$PRIV_KEY" -out "$PUB_KEY"

echo "RSA keypair generated successfully:"
echo "  Private key: $PRIV_KEY"
echo "  Public key:  $PUB_KEY"

