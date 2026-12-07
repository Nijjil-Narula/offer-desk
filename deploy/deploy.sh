#!/usr/bin/env bash
# Deploy ONE specific commit that CI has already built and tested.
#     bash deploy/deploy.sh <40-character commit SHA>
# It: checks out that commit (so compose files and migrations match the images), pulls the two published images,
# migrates the database, restarts the changed services, and waits until they are healthy.
# It never builds anything on the server and never runs "docker compose down -v" (that would delete Vault's volume
# and make every case unreadable). To roll back, run it again with the previous SHA (it prints that SHA).
set -euo pipefail

fail() { echo "ERROR: $*" >&2; exit 1; }

main() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.."

  if [ "${OFFERDESK_LOCK_HELD:-}" != "1" ]; then
    exec 9> .git/deploy.lock
    flock -n 9 || fail "another deploy is running (automatic or manual). Wait for it to finish, then run this again."
  fi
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
  changed=""
  if [ "$previous" != "none" ] && git cat-file -e "${previous}^{commit}" 2>/dev/null; then
    changed="$(git diff --name-only "$previous" "$SHA" -- nginx vault oauth2-proxy || true)"
  fi
  git checkout --quiet --detach "$SHA"
  # The host-side Python tools (migrations) must match this commit's requirements.
  if [ "$previous" = "none" ] || ! git diff --quiet "$previous" "$SHA" -- requirements.txt 2> /dev/null; then
    .venv/bin/pip install --quiet -r requirements.txt
  fi

  owner="$(git remote get-url origin | sed -E 's#.*github\.com[:/]([^/]+)/.*#\1#' | tr '[:upper:]' '[:lower:]')"
  [ -n "$owner" ] || fail "could not work out the GitHub owner from the git remote"
  export GHCR_OWNER="$owner" IMAGE_TAG="$SHA"
  COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.prod.yml)

  "${COMPOSE[@]}" config --quiet
  # Pull only OUR two images (app and portal). Third-party images (postgres, vault, nginx) are never upgraded by surprise.
  "${COMPOSE[@]}" pull app portal
  # OPTIONAL: check the image signatures with Cosign. OFF unless COSIGN_VERIFY=1 (needs cosign installed and the images signed by CI).
  if [ "${COSIGN_VERIFY:-0}" = "1" ]; then
    command -v cosign > /dev/null 2>&1 || fail "COSIGN_VERIFY=1 but cosign is not installed"
    for img in "ghcr.io/$owner/offer-desk/desk:$SHA" "ghcr.io/$owner/offer-desk/portal:$SHA"; do
      cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-identity-regexp "^https://github.com/$owner/" "$img" > /dev/null || fail "signature check failed for $img"
    done
    echo "Image signatures verified (Cosign)."
  fi
  .venv/bin/python -m db.migrate
  "${COMPOSE[@]}" up -d --remove-orphans
  # Record what the stack is running NOW, even if it turns out unhealthy: other tools (staff.sh) restart services from this record.
  [ "$previous" = "none" ] || echo "$previous" > .git/previous-sha
  echo "$SHA" > .git/deployed-sha

  # nginx reads its configuration from files on this server. "up -d" does not notice when those files change, so reload it
  # (the test first: a broken configuration is refused and the running one stays in place).
  if docker ps --format '{{.Names}}' | grep -qx offerdesk-nginx; then
    docker exec offerdesk-nginx nginx -t
    docker exec offerdesk-nginx nginx -s reload
  fi
  if echo "$changed" | grep -q '^vault/'; then
    echo "NOTE: files under vault/ changed in this release. They are only read at start-up. At a quiet moment run:"
    echo "      docker compose restart vault vault-unseal     (Vault comes back sealed and is unsealed automatically within seconds)"
  fi

  echo "Waiting for the services to become healthy..."
  for _ in $(seq 1 "${HEALTH_TRIES:-30}"); do
    bad=0
    for c in offerdesk-postgres offerdesk-vault offerdesk-app offerdesk-portal; do
      s="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}' "$c" 2>/dev/null || echo missing)"
      [ "$s" = "healthy" ] || bad=1
    done
    for c in offerdesk-nginx offerdesk-waf offerdesk-oauth2-proxy; do
      s="$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo missing)"
      [ "$s" = "running" ] || bad=1
    done
    [ "$bad" -eq 0 ] && break
    sleep "${HEALTH_SLEEP:-5}"
  done
  "${COMPOSE[@]}" ps
  [ "$bad" -eq 0 ] || fail "services are not healthy after 150 s. Look at:  docker compose logs --tail 100   Previous version was: $previous"

  if [ "$previous" = "none" ]; then
    echo "Deployed $SHA (first deployment on this server)."
  else
    echo "Deployed $SHA. Previous version: $previous (to roll back: bash deploy/deploy.sh $previous)"
  fi
}

main "$@"; exit $?
