#!/bin/sh
# Keeps Vault unsealed. Runs forever beside Vault: after any restart of Docker or of the laptop, Vault starts SEALED and
# this unseals it within seconds, so the app and the portal come up without anybody typing a key.
#
# DEMO TRADE-OFF (say it plainly): the unseal key is in .env, on the same machine as Vault's data. Anyone who can read the
# project folder can unseal Vault. That is the same exposure as the database password and the SMTP password in that file.
# In production Google Cloud KMS auto-unseals Vault and no key sits in a file.
echo "vault-unseal: watching ${VAULT_ADDR}"
while true; do
  out=$(vault status -format=json 2>/dev/null)
  if [ -z "$out" ]; then sleep 3; continue; fi                         # Vault not reachable yet
  initialized=$(echo "$out" | grep -o '"initialized": *[a-z]*' | grep -o '[a-z]*$')
  sealed=$(echo "$out" | grep -o '"sealed": *[a-z]*' | grep -o '[a-z]*$')
  if [ "$initialized" = "false" ]; then
    echo "vault-unseal: Vault has not been initialised yet. Run the one-time bootstrap (see LIVE_DEMO_RUNBOOK.md)."
  elif [ "$sealed" = "true" ]; then
    if [ -z "${VAULT_UNSEAL_KEY:-}" ]; then
      echo "vault-unseal: Vault is sealed but VAULT_UNSEAL_KEY is not set in .env"
    elif printf '{"key":"%s"}' "$VAULT_UNSEAL_KEY" | vault write sys/unseal - >/dev/null 2>&1; then   # key on stdin (printf is a shell built-in), never on a command line
      echo "vault-unseal: unsealed"
    else
      echo "vault-unseal: the unseal key was rejected (is it the key for THIS Vault volume?)"
    fi
  fi
  sleep 5
done
