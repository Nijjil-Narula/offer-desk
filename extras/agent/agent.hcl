# OpenBao Agent: logs in to OpenBao by itself (AppRole), keeps the token renewed, and writes it to a file that the app and the portal read.
# So no long-lived token has to be copied into .env or handed to the apps by hand.
vault {
  address = "http://vault:8200"
}

auto_auth {
  method "approle" {
    config = {
      role_id_file_path                   = "/creds/role_id"
      secret_id_file_path                 = "/creds/secret_id"
      remove_secret_id_file_after_reading = false
    }
  }
  sink "file" {
    config = {
      path = "/token/token"
      mode = 0640          # owner (the Agent) reads and writes; the group (gid 1000, which app and portal join) reads; nobody else can
    }
  }
}
