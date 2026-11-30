# Running Offer Desk on a server (Ubuntu 24.04)

The whole system runs on one Linux server. Nothing runs on anybody's laptop. Everything here is a **script in this folder**;
you only paste the commands below.

**What is where**
| Thing | Lives |
|---|---|
| The application | two Docker images built and tested by CI, pulled from GitHub (`ghcr.io/<owner>/offer-desk/desk` and `/portal`) |
| Database and Vault data | Docker volumes `pgdata` and `vaultdata` on the server's disk |
| Secrets | `.env` and `certs/` on the server only. They are never in Git. |
| How people reach it | Tailscale Funnel: no inbound port is opened on the cloud firewall |

---

## First-time setup (once)

**1. Before you start, have these ready**
- A Tailscale account for the organisation (HTTPS certificates and Funnel must be switched on in its admin console).
- A Google OAuth client for staff login. You will add one new redirect address to it (step 5).
- A password manager. You will store four things in it (step 14).
- The Gmail address and app password for sending mail, if `MAIL_MODE=smtp`.

**2. Put the project on the server and prepare it**
```
sudo mkdir -p /opt/offer-desk && sudo chown "$(id -un)": /opt/offer-desk
git clone https://github.com/Nijjil-Narula/offer-desk.git /opt/offer-desk
cd /opt/offer-desk
bash deploy/server-setup.sh
```
Then **log out and log in again** (this activates your permission to use Docker).

**3. Join Tailscale and find the server's public name**
```
sudo tailscale up
tailscale status --json | jq -r '.Self.DNSName' | sed 's/\.$//'
```
The second command prints a name like `offerdesk-vm.tail1234.ts.net`. Below it is written `<host>`.

**4. Create `.env` (secrets are generated here and never leave this server)**
```
cd /opt/offer-desk && cp .env.example .env
.venv/bin/python -m scripts.set_env \
  POSTGRES_PASSWORD="$(openssl rand -hex 24)" \
  APP_DB_PASSWORD="$(openssl rand -hex 24)" \
  OAUTH2_PROXY_COOKIE_SECRET="$(python3 -c 'import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode())')" \
  GOOGLE_CLIENT_ID="<from Google Cloud>" GOOGLE_CLIENT_SECRET="<from Google Cloud>" \
  PORTAL_BASE_URL="https://<host>" \
  STAFF_PUBLIC_ORIGIN="https://<host>:8443" \
  OAUTH2_PROXY_REDIRECT_URL="https://<host>:8443/oauth2/callback" \
  STAFF_TA_EMAILS="<ta addresses, comma separated>" \
  STAFF_APPROVER_EMAILS="<approver addresses>" \
  DPO_CONTACT_EMAIL="<real privacy contact>"
```
Add `MAIL_MODE=smtp SMTP_USER=... SMTP_APP_PASSWORD=...` the same way when you want real email.
**`PORTAL_BASE_URL`, `STAFF_PUBLIC_ORIGIN` and `OAUTH2_PROXY_REDIRECT_URL` fall back to `localhost` if you forget them:
check all three.**

**5. Google: allow the new login address.** In Google Cloud Console, open the OAuth client and add
`https://<host>:8443/oauth2/callback` to the authorised redirect URIs.

**6. Who may log in, and the live nginx door**
```
printf '%s\n' "ta@example.org" "approver@example.org" > oauth2-proxy/allowed-emails.txt
cp nginx/live/staff-live.conf.example nginx/live/staff-live.conf
```
Every address here must also be in `STAFF_TA_EMAILS` or `STAFF_APPROVER_EMAILS`. One account holds one role.

**7. Certificates (a new device CA, created on this server)**
```
bash deploy/make-certs.sh          # asks for a passphrase for the CA key
sudo bash deploy/renew-cert.sh     # fetches the real certificate for <host> from Tailscale
```
The CA key never leaves this server. Staff devices get certificates signed by it (step 11).

**8. Pick the version to run.** Open the repository's **Actions** tab, take the newest green run on `main`, and copy its full
commit SHA (40 characters). You can also run `git fetch && git rev-parse origin/main` in `/opt/offer-desk`.
CI publishes images for a commit only when all its checks pass.

**9. Start the database and Vault, then set Vault up**
```
export GHCR_OWNER=nijjil-narula IMAGE_TAG=<the 40-character SHA>
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d postgres vault
.venv/bin/python -m scripts.vault_bootstrap
```
`vault_bootstrap` creates the unseal key and tokens inside `.env`, and writes a one-time backup file under `secrets/`.

**10. Start everything**
```
bash deploy/deploy.sh <the 40-character SHA>
```
It checks out that commit, pulls the images, migrates the database, starts the services and waits for them to be healthy.

**11. Expose it with Funnel.** On the laptop where the live demo works, run `tailscale funnel status` and **copy that
configuration**: the laptop is the reference. Expected shape, from the comments in `docker-compose.yml`:
```
sudo tailscale funnel --bg --https=443 https+insecure://127.0.0.1:8444     # candidate door (behind the WAF)
sudo tailscale funnel --bg --tcp=8443 tcp://127.0.0.1:8443                 # staff door (mutual TLS, ends in nginx)
tailscale funnel status
```
Then issue each staff member's device certificate:
```
.venv/bin/python -m scripts.issue_device_cert --name ta-person-1
```
It prints a one-time password. Hand over the `.p12` file and the password through different channels.

**12. Verify.** Follow `LIVE_DEMO_RUNBOOK.md` (`scripts/live_verify.py`) against `<host>`. Then log in as a TA from a device with a certificate.

**13. Switch on the scheduled jobs and take the first backup**
```
sudo systemctl enable --now offerdesk-cert-renew.timer offerdesk-backup.timer
sudo bash deploy/backup.sh
```
Backups land in `/var/backups/offerdesk` (14 days kept). They are on the same disk, so also switch on Azure's own VM backup.

**14. Put these four things in the password manager. Nothing on this server can recreate them.**
1. `.env` (the whole file; it holds the Vault unseal key and root token)
2. `certs/ca-private/ca.key` **and** its passphrase
3. The files under `secrets/` (the one-time Vault backup)
4. The Google OAuth client secret and the mail app password

**15. Reboot test.** `sudo reboot`. After about two minutes: `docker ps` shows everything running, Vault is unsealed, and
`sudo tailscale funnel status` still lists both doors. The staff dashboard must open with a device certificate.

---

## Every release
1. Merge on GitHub. Wait for the green run on `main` (it ends with "Publish images").
2. Copy the full SHA of that commit.
3. On the server: `cd /opt/offer-desk && bash deploy/deploy.sh <SHA>`

**Roll back:** run `deploy.sh` again with the previous SHA (the script prints it). Database migrations are not reversed:
only roll back across a release that did not change the database.

## Never do this
- `docker compose down -v` deletes the Vault volume. Every case becomes unreadable for ever.
- Edit files in `/opt/offer-desk` by hand. Change the repository and redeploy.
- Put `.env`, anything under `certs/`, or `secrets/` into Git, a chat or an email.

## What the jobs do for you
| Job | When | What |
|---|---|---|
| `offerdesk-backup.timer` | every night 02:00 India time | database dump and Vault snapshot, 14 days kept |
| `offerdesk-cert-renew.timer` | every Sunday | renews the staff-door certificate (90-day certificates) and reloads nginx |
| unattended upgrades | daily | security updates, with a reboot at 03:00 India time only when required |
| Docker log rotation | always | 10 MB x 5 files per container |
| Memory caps | always | each long-running container has a ceiling (3.0 GiB in total), so one runaway cannot starve the rest |

## Checking memory
`docker stats --no-stream` shows what each container uses. Measured at idle on the laptop: 613 MiB for all eight together.
If a container is ever killed for memory, `docker inspect -f '{{.State.OOMKilled}}' offerdesk-<name>` prints `true`: raise its cap in `docker-compose.prod.yml`.

## Known limits (be honest about them)
- One server: if it is down, the system is down. There is no failover.
- The Vault unseal key sits in `.env` on the server. Production hardening: unseal with Azure Key Vault.
- The staff door cannot record the visitor's IP address (raw TCP passthrough); the device-certificate fingerprint and the Google account identify the visit.
- Backups are on the server's own disk; keep Azure VM backup on.
