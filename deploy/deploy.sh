#!/usr/bin/env bash
# Deploy ONE specific commit that CI has already built and tested.
#     bash deploy/deploy.sh <40-character commit SHA>
# It: checks out that commit (so compose files and migrations match the images), pulls the two published images,
# migrates the database, restarts the changed services, and waits until they are healthy.
# It never builds anything on the server and never runs "docker compose down -v" (that would delete Vault's volume
# and make every case unreadable). To roll back, run it again with the previous SHA (it prints that SHA).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail() { echo "ERROR: $*" >&2; exit 1; }
SHA="${1:-}"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || fail "usage: bash deploy/deploy.sh <40-character commit SHA>  (copy it from the CI run on GitHub)"
[ -f .env ] || fail ".env is missing. Follow the first-time steps in deploy/README.md."
[ -x .venv/bin/python ] || fail ".venv is missing. Run deploy/server-setup.sh first."

token="$(grep -E '^VAULT_APP_TOKEN=' .env | head -1 | cut -d= -f2- | tr -d '\r')"
if [ -z "$token" ] || echo "$token" | grep -Eqi 'replace|change|your-|xxx'; then
  fail "Vault is not set up yet (VAULT_APP_TOKEN in .env is empty or a placeholder). Do the first-time Vault steps in deploy/README.md."
fi

git fetch --quiet origin
git cat-file -e "${SHA}^{commit}" 2>/dev/null || fail "commit $SHA not found on GitHub. Did the merge finish and CI publish the images?"
previous="$(cat .git/deployed-sha 2>/dev/null || echo none)"
git checkout --quiet --detach "$SHA"

owner="$(git remote get-url origin | sed -E 's#.*github\.com[:/]([^/]+)/.*#\1#' | tr '[:upper:]' '[:lower:]')"
[ -n "$owner" ] || fail "could not work out the GitHub owner from the git remote"
export GHCR_OWNER="$owner" IMAGE_TAG="$SHA"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.prod.yml)

"${COMPOSE[@]}" config --quiet
# Pull only OUR two images (app and portal). Third-party images (postgres, vault, nginx) are never upgraded by surprise.
"${COMPOSE[@]}" pull app portal
.venv/bin/python -m db.migrate
"${COMPOSE[@]}" up -d --remove-orphans

echo "Waiting for the services to become healthy..."
for _ in $(seq 1 "${HEALTH_TRIES:-30}"); do
  bad=0
  for c in offerdesk-postgres offerdesk-vault offerdesk-app offerdesk-portal; do
    s="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}' "$c" 2>/dev/null || echo missing)"
    [ "$s" = "healthy" ] || bad=1
  done
  [ "$bad" -eq 0 ] && break
  sleep "${HEALTH_SLEEP:-5}"
done
"${COMPOSE[@]}" ps
[ "$bad" -eq 0 ] || fail "services are not healthy after 150 s. Look at:  docker compose logs --tail 100   Previous version was: $previous"

echo "$SHA" > .git/deployed-sha
echo "Deployed $SHA. Previous version: $previous (to roll back: bash deploy/deploy.sh $previous)"
