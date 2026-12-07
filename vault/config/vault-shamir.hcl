# OpenBao (was HashiCorp Vault) with persistent storage (instead of dev mode) so the encryption keys and the cases survive a restart of Docker
# or of the laptop. Integrated (Raft) storage: a local on-disk store, HashiCorp's recommended choice for one node.
# LEGACY (old key-in-.env mode): this file has NO seal block, so OpenBao uses the default Shamir seal and the vault-unseal helper
# applies the one unseal key from .env. Use it only with:  VAULT_CONFIG_FILE=./vault/config/vault-shamir.hcl  and  --profile legacy-unseal
# The normal config is vault.hcl (static-seal auto-unseal, no unseal key in .env).
ui            = false
disable_mlock = true               # required by HashiCorp when using integrated storage
api_addr      = "http://vault:8200"
cluster_addr  = "http://vault:8201"

storage "raft" {
  path    = "/openbao/file"        # the named Docker volume "baodata"
  node_id = "offerdesk-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"     # reachable only on the private Docker network and on 127.0.0.1 (see docker-compose.yml)
  tls_disable = true
}
