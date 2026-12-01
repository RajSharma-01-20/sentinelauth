#!/usr/bin/env sh
set -eu
key="$(dirname "$0")/../keys/jwt_private.pem"
if [ ! -f "$key" ]; then
  echo "Missing $key. Generate the signing key first." >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo so the container's uid 10001 can read the private key." >&2
  exit 1
fi
chown 10001:10001 "$key"
chmod 0400 "$key"
echo "Signing key is owned by uid 10001 and readable only by that owner."
