# Optional extras

Everything here is **opt-in**. The normal `docker compose up -d` does not start any of it. Use both compose files:

```
F="-f docker-compose.yml -f docker-compose.extras.yml"
docker compose $F --profile logs   up -d fluent-bit     # every container's logs collected into one file
docker compose $F --profile ids    up -d crowdsec       # attack detection (alerts only, blocks nothing)
docker compose $F --profile backup run --rm restic      # encrypted, de-duplicated backups of ./backups
```

| Extra | What it does | Tested on the laptop | Memory (idle) |
|---|---|---|---|
| Restic (`backup`) | Encrypts and keeps 14 daily + 8 weekly copies of the `./backups` folder (database dump + OpenBao snapshot). Needs `RESTIC_PASSWORD` in `.env` and in your password manager. | Yes: backup, check, and a restore whose files were byte-identical | runs for seconds |
| Fluent Bit (`logs`) | Tails every container's Docker log into one file in the `fluentlogs` volume. | Yes: nginx, app and others appear in the file | about 5 MiB |
| CrowdSec (`ids`) | Reads the nginx and WAF logs through the Docker socket and raises alerts for scanners and brute force. **Detect only.** | Partly: it installs its rules and parses the staff-door log lines; no alert fired because test traffic comes from the Docker network, which it ignores by design. The candidate door (8444) has `access_log off`, so CrowdSec sees only the staff door. | about 50 MiB |
| SOPS + age (`sops/sops.sh`) | Encrypts `.env` into `.env.enc` so a copy or backup of the folder does not expose secrets. Needs `secrets/age.key` (keep in your password manager). | Yes: encrypt, check, decrypt round trip | none |
| Tailscale policy (`tailscale/policy.example.hujson`) | A DRAFT access policy and Tailscale SSH rule for admins only. | No: it lives in the Tailscale admin console; paste it in yourself and use "Preview rules" first | none |

| OpenBao PKI (`pki/pki.sh`) | A CA inside OpenBao for device certificates, with issue, revoke and CRL. | Yes: `selftest` (issue, verify, revoke, CRL lists it, verify then fails). Not wired into nginx (mTLS is sidelined) | none |
| OpenBao Agent (`../docker-compose.agent.yml`, `agent/`) | Logs in itself and keeps the app's token renewed in a file, so the apps hold no static token. | Yes: apps healthy on it, round trip, survives an OpenBao restart | about 10 MiB |

Also on the branch, not in this folder: `.github/workflows/security-scan.yml` (pip-audit, Bandit, Hadolint, Semgrep, Grype; informational only) and
`.github/workflows/sign-images.yml` (Cosign keyless signing, recorded in the Rekor log). Neither has run on GitHub yet.

CrowdSec needs the Docker socket (read-only). Anything that can read that socket can learn a lot about the host: that is the price of
the easy setup, and why it is opt-in. If you do not want that, skip `ids`.
