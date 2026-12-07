#!/usr/bin/env bash
# Keep .env encrypted at rest with SOPS + age, so a copy of the project folder, a backup or a git mistake does not expose the secrets.
#   extras/sops/sops.sh keygen     one time: makes secrets/age.key (the private key; keep it in your password manager) and prints the public key
#   extras/sops/sops.sh encrypt    .env  ->  .env.enc   (safe to keep in backups; .env.enc is still gitignored by .env.* rule: commit only if you decide to)
#   extras/sops/sops.sh decrypt    .env.enc -> .env      (use on a new machine, with secrets/age.key in place)
#   extras/sops/sops.sh check      proves .env.enc decrypts to the current .env (blank lines are not kept by SOPS)
# Runs SOPS and age from pinned Docker images: nothing to install.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export MSYS_NO_PATHCONV=1
SOPS_IMG="ghcr.io/getsops/sops@sha256:c004663671f8443f08bcff4ee2f292468c7ce0faff3098aa3955028cc0d66672"   # v3.10.2
AGE_IMG="alpine:3.20"
KEY=secrets/age.key
sops() { docker run --rm -i -e SOPS_AGE_KEY_FILE=/k/age.key -v "$PWD/secrets:/k:ro" -v "$PWD:/w" -w /w "$SOPS_IMG" "$@"; }
norm() { tr -d '\015' < "$1" | sed -e '1s/^\xef\xbb\xbf//'; }   # .env may start with a BOM or have Windows line endings; SOPS needs plain lines
recipient() { grep -o 'age1[a-z0-9]*' "$KEY" | head -1; }
case "${1:-}" in
  keygen)
    [ -e "$KEY" ] && { echo "$KEY already exists; not overwriting it." >&2; exit 1; }
    mkdir -p secrets; umask 077
    docker run --rm "$AGE_IMG" sh -c 'apk add -q age >/dev/null && age-keygen 2>/dev/null' > "$KEY"
    echo "created $KEY. Public key: $(recipient)"; echo "PUT $KEY IN YOUR PASSWORD MANAGER NOW: without it .env.enc cannot be opened." ;;
  encrypt) [ -f .env ] || { echo ".env missing" >&2; exit 1; }
    norm .env | sops --encrypt --input-type dotenv --output-type dotenv --age "$(recipient)" /dev/stdin > .env.enc; echo ".env.enc written" ;;
  decrypt) [ -f .env.enc ] || { echo ".env.enc missing" >&2; exit 1; }
    [ -e .env ] && { echo ".env already exists; move it away first." >&2; exit 1; }
    sops --decrypt --input-type dotenv --output-type dotenv .env.enc > .env && echo ".env restored" ;;
  check) sops --decrypt --input-type dotenv --output-type dotenv .env.enc | grep -v '^$' | cmp -s - <(norm .env | grep -v '^$') && echo "OK: .env.enc decrypts to the current .env (blank lines are not kept by SOPS)" || { echo "MISMATCH" >&2; exit 1; } ;;
  *) sed -n 2,9p "$0"; exit 1 ;;
esac
