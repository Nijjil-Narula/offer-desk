#!/usr/bin/env bash
# One-time setup for the OpenBao Agent: turns on AppRole login, creates the role (same policy as the app token: offerdesk-app),
# and stores the role id and a secret id in the Docker volume "agentcreds" (only the Agent container can read it; the apps cannot).
# Safe to run again: it re-uses the role and makes a fresh secret id. Uses the root token from .env, like scripts/vault_bootstrap.py.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export MSYS_NO_PATHCONV=1
TOKEN="$(grep -E '^VAULT_DEV_ROOT_TOKEN=' .env | head -1 | cut -d= -f2- | tr -d '\r"')"
[ -n "$TOKEN" ] || { echo "VAULT_DEV_ROOT_TOKEN is not in .env" >&2; exit 1; }
F="-f docker-compose.yml -f docker-compose.agent.yml"
bao() { docker compose $F exec -T -e BAO_TOKEN="$TOKEN" vault bao "$@"; }
bao auth list | grep -q '^approle/' || bao auth enable approle >/dev/null
# token_period: the Agent can renew the token for ever, but if the Agent stops, the token dies within 1 hour.
# secret_id_ttl=720h: the secret id the Agent logs in with stops working after 30 days (NOT for ever). The Agent only needs it to log in
# (at start, or after a long stop); while it runs it just renews its token. Re-run this script at least every 30 days (it makes a fresh one).
bao write auth/approle/role/offerdesk-app token_policies=offerdesk-app token_period=1h token_no_default_policy=true secret_id_ttl=720h secret_id_num_uses=0 token_num_uses=0 >/dev/null
role_id="$(bao read -field=role_id auth/approle/role/offerdesk-app/role-id | tr -d '\r')"
secret_id="$(bao write -f -field=secret_id auth/approle/role/offerdesk-app/secret-id | tr -d '\r')"
docker compose $F up --no-start openbao-agent >/dev/null 2>&1 || true
# write both values into the volume through stdin (never on a command line)
printf '%s' "$role_id"   | docker run --rm -i -v offerdesk_agentcreds:/creds alpine:3.20 sh -c 'cat > /creds/role_id && chown 100:1000 /creds/role_id && chmod 600 /creds/role_id'
printf '%s' "$secret_id" | docker run --rm -i -v offerdesk_agentcreds:/creds alpine:3.20 sh -c 'cat > /creds/secret_id && chown 100:1000 /creds/secret_id && chmod 600 /creds/secret_id'
docker run --rm -v offerdesk_agenttoken:/token alpine:3.20 chown 100:1000 /token     # the Agent (user openbao) writes the token here
echo "(the secret id expires in 30 days: re-run this script before then)"
echo "AppRole 'offerdesk-app' ready; credentials stored in the agentcreds volume. Now:  docker compose $F up -d"
