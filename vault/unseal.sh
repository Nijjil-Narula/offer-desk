#!/bin/sh
# Keeps OpenBao unsealed. Runs forever beside it: after any restart of Docker or of the laptop, OpenBao starts SEALED and
# this unseals it within seconds, so the app and the portal come up without anybody typing a key.
#
# Uses plain wget against the HTTP API (not the 180 MB "bao" program) so this helper needs only a few MiB of memory.
#
# DEMO TRADE-OFF (say it plainly): the unseal key is in .env, on the same machine as the data. Anyone who can read the
# project folder can unseal it. That is the same exposure as the database password and the SMTP password in that file.
# In production Google Cloud KMS auto-unseals it and no key sits in a file.
echo "vault-unseal: watching ${BAO_ADDR}"
while true; do
  out=$(wget -q -O - -T 4 "${BAO_ADDR}/v1/sys/seal-status" 2>/dev/null)
  if [ -z "$out" ]; then sleep 3; continue; fi                         # not reachable yet
  initialized=$(echo "$out" | grep -o '"initialized": *[a-z]*' | grep -o '[a-z]*$')
  sealed=$(echo "$out" | grep -o '"sealed": *[a-z]*' | grep -o '[a-z]*$')
  if [ "$initialized" = "false" ]; then
    echo "vault-unseal: not initialised yet. Run the one-time bootstrap (see LIVE_DEMO_RUNBOOK.md)."
  elif [ "$sealed" = "true" ]; then
    if [ -z "${VAULT_UNSEAL_KEY:-}" ]; then
      echo "vault-unseal: sealed but VAULT_UNSEAL_KEY is not set in .env"
    elif printf '{"key":"%s"}' "$VAULT_UNSEAL_KEY" | wget -q -O /dev/null -T 4 --header 'Content-Type: application/json' --post-file=/dev/stdin "${BAO_ADDR}/v1/sys/unseal" 2>/dev/null; then   # key on stdin, never on a command line
      echo "vault-unseal: unsealed"
    else
      echo "vault-unseal: the unseal key was rejected (is it the key for THIS volume?)"
    fi
  fi
  sleep 5
done
