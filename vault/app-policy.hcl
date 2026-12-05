# What the application's Vault token may do: nothing more. Used by scripts/vault_bootstrap.py and the vault-init service.
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self"  { capabilities = ["update"] }
path "transit/keys/case-*"    { capabilities = ["create", "read", "update", "delete"] }
path "transit/encrypt/case-*" { capabilities = ["update"] }
path "transit/decrypt/case-*" { capabilities = ["update"] }
path "secret/data/offerdesk/*" { capabilities = ["create", "read", "update"] }
path "transit/keys/audit-anchor"   { capabilities = ["create", "read", "update"] }
path "transit/sign/audit-anchor"   { capabilities = ["update"] }
path "transit/verify/audit-anchor" { capabilities = ["update"] }
