#!/usr/bin/env bash
# Nightly backup of what cannot be rebuilt: the database and Vault's data (a consistent Raft snapshot).
# The two belong TOGETHER: the database holds encrypted fields that only Vault's keys can open.
# NOT included on purpose (back these up by hand, into a password manager): .env, the Vault unseal key and root token,
# and certs/ca-private/ca.key with its passphrase. A Vault snapshot is useless without the unseal key.
# These files live on the same disk as the server: also keep Azure's disk backup switched on, or copy this folder off the server.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077
export MSYS_NO_PATHCONV=1      # Git Bash on Windows must not rewrite /paths given to docker

fail() { echo "ERROR: $*" >&2; exit 1; }
get() { grep -E "^$1=" .env | head -1 | cut -d= -f2- | tr -d '\r'; }

DEST="${BACKUP_DIR:-/var/backups/offerdesk}"
KEEP_DAYS="${KEEP_DAYS:-14}"
[ -f .env ] || fail ".env is missing"
PGU="$(get POSTGRES_USER)"; PGDB="$(get POSTGRES_DB)"; ROOT_TOKEN="$(get VAULT_DEV_ROOT_TOKEN)"
[ -n "$PGU" ] && [ -n "$PGDB" ] && [ -n "$ROOT_TOKEN" ] || fail "POSTGRES_USER, POSTGRES_DB or VAULT_DEV_ROOT_TOKEN is missing from .env"

mkdir -p "$DEST"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
db_tmp="$DEST/db-$stamp.dump.tmp"; vault_tmp="$DEST/vault-$stamp.snap.tmp"
trap 'rm -f "$db_tmp" "$vault_tmp"' EXIT

docker exec offerdesk-postgres pg_dump -U "$PGU" -d "$PGDB" -Fc > "$db_tmp"
[ "$(stat -c %s "$db_tmp")" -gt 2048 ] || fail "the database dump is suspiciously small; keeping the previous backups"
docker exec -i offerdesk-postgres pg_restore --list < "$db_tmp" > /dev/null || fail "the database dump cannot be read back"

export BAO_TOKEN="$ROOT_TOKEN"
# The snapshot is streamed out of the container (no docker cp, no host path inside the container), which also works from Git Bash on Windows.
docker exec -e BAO_TOKEN offerdesk-vault sh -c 'bao operator raft snapshot save /tmp/offerdesk.snap >/dev/null && cat /tmp/offerdesk.snap && rm -f /tmp/offerdesk.snap' > "$vault_tmp"
unset BAO_TOKEN
[ -s "$vault_tmp" ] || fail "the Vault snapshot is empty"

mv "$db_tmp" "$DEST/db-$stamp.dump"
mv "$vault_tmp" "$DEST/vault-$stamp.snap"
trap - EXIT
( cd "$DEST" && sha256sum "db-$stamp.dump" "vault-$stamp.snap" > "sha256-$stamp.txt" )
find "$DEST" -type f \( -name 'db-*' -o -name 'vault-*' -o -name 'sha256-*' \) -mtime +"$KEEP_DAYS" -delete
echo "Backup $stamp written to $DEST (kept $KEEP_DAYS days):"
printf "  %s\n" "$DEST"/*"$stamp"*
