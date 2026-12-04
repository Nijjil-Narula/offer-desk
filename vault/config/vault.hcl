# OpenBao (was HashiCorp Vault) with persistent storage (instead of dev mode) so the encryption keys and the cases survive a restart of Docker
# or of the laptop. Integrated (Raft) storage: a local on-disk store, HashiCorp's recommended choice for one node.
# DEMO setup: one unseal key kept in .env and applied by the vault-unseal helper. In production this is replaced by
# Google Cloud KMS auto-unseal.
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
