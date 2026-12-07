# OpenBao (was HashiCorp Vault) with persistent storage (instead of dev mode) so the encryption keys and the cases survive a restart of Docker
# or of the laptop. Integrated (Raft) storage: a local on-disk store, HashiCorp's recommended choice for one node.
# AUTO-UNSEAL with OpenBao's STATIC SEAL (open source, no cloud key service): OpenBao reads a 32-byte key from a file at start-up
# and unseals itself. No unseal key lives in .env and no helper container is needed. The file is mounted read-only at
# /run/openbao-seal/unseal.key (laptop: secrets/seal/unseal.key, made by `python -m scripts.gen_seal_key`; Azure later: a tmpfs file
# unsealed from the VM's vTPM, see extras/vtpm/). Honest limit: whoever can read that file can open the data; it protects copies of
# the data (backups, snapshots, .env), not a machine whose key file an attacker can read.
# If the file is missing OpenBao refuses to start (it never starts quietly sealed): the app then cannot reach it and fails closed.
ui            = false
disable_mlock = true               # required by HashiCorp when using integrated storage
api_addr      = "http://vault:8200"
cluster_addr  = "http://vault:8201"

storage "raft" {
  path    = "/openbao/file"        # the named Docker volume "baodata"
  node_id = "offerdesk-1"
}

seal "static" {
  current_key_id = "offerdesk-seal-1"                         # a label; it must change whenever the key in the file changes (rotation)
  current_key    = "file:///run/openbao-seal/unseal.key"      # 32 random bytes written as 64 hex characters
}

listener "tcp" {
  address     = "0.0.0.0:8200"     # reachable only on the private Docker network and on 127.0.0.1 (see docker-compose.yml)
  tls_disable = true
}
