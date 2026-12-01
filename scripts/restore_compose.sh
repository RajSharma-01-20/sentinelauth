#!/usr/bin/env sh
set -eu
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "Usage: $0 path/to/sentinelauth-YYYYMMDDTHHMMSSZ.dump" >&2
  exit 2
fi
printf 'This overwrites the current SentinelAuth database. Type RESTORE-OVERWRITE to continue: '
read -r answer
if [ "$answer" != "RESTORE-OVERWRITE" ]; then
  echo "Restore cancelled."
  exit 1
fi
case "$1" in
  /*) dump="$1" ;;
  *) dump="$(pwd)/$1" ;;
esac
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
docker compose -f "$root/docker-compose.yml" exec -T postgres \
  pg_restore --clean --if-exists --no-owner -U sentinel -d sentinelauth < "$dump"
echo "Restore complete. Recheck the app and audit history before reopening access."
