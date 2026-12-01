#!/usr/bin/env sh
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
out="$root/backups"
mkdir -p "$out"
chmod 700 "$out"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
file="$out/sentinelauth-$stamp.dump"
docker compose -f "$root/docker-compose.yml" exec -T postgres \
  pg_dump -U sentinel -d sentinelauth -Fc > "$file"
chmod 600 "$file"
echo "Created host-protected backup: $file"
echo "Encrypt it and copy it to an access-controlled off-host location."
