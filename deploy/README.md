# Running Offer Desk on a server (Ubuntu 24.04)

The whole system runs on one Linux server. Nothing runs on anybody's laptop. Everything here is a **script in this folder**;
you only paste the commands below.

**What is where**
| Thing | Lives |
|---|---|
| The application | two Docker images built and tested by CI, pulled from GitHub (`ghcr.io/<owner>/offer-desk/desk` and `/portal`) |
| Database and Vault data | Docker volumes `pgdata` and `baodata` on the server's disk |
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
cp nginx/live/staff-live.conf.example nginx/live/staff-live.conf
printf '%s\n' "<first TA email>" "<the approver email>" > oauth2-proxy/allowed-emails.txt
```
Every address here must also be in `STAFF_TA_EMAILS` or `STAFF_APPROVER_EMAILS` (step 4). One account holds ONE role, and the app refuses to start
if it is in both. From the first start on, add and remove people with `scripts.staff_manager` (see **Day-to-day** below), never by hand.

**7. Local nginx TLS certificate and Tailscale certificate**
```
bash deploy/make-certs.sh          # creates nginx's local server.pem (and the device CA)
sudo bash deploy/renew-cert.sh     # fetches the real certificate for <host> from Tailscale
```
Strict device-certificate mTLS is **ON**: every staff laptop needs a certificate from `scripts.cert_manager` (see **Give a laptop its certificate** below), and staff also sign in with Google OAuth (`allowed-emails.txt` + role lists).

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
Then open the staff dashboard (`https://<host>:8443`). Note: Google login (`oauth2-proxy`, `REQUIRE_STAFF_LOGIN=true`) is ON by default; device certificates (`REQUIRE_DEVICE_CERT=true`, strict mTLS) are ON too. If you ever sideline Google login too, keep port 8443 private (turn Funnel off on 8443: `sudo tailscale funnel --tcp=8443 off`).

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

**15. Switch on automatic deployment** (only after steps 10 to 13 work):
```
sudo systemctl enable --now offerdesk-auto-deploy.timer
bash deploy/auto-deploy.sh status
```

**16. Reboot test.** `sudo reboot`. After about two minutes: `docker ps` shows everything running, Vault is unsealed, and
`sudo tailscale funnel status` still lists both doors. The staff dashboard must open.

---

## Releases are automatic
Merge on GitHub. About 2 to 5 minutes after CI turns green on `main`, the server deploys that commit by itself. Nothing to copy, nothing to run.
`deploy/auto-deploy.sh` runs every 2 minutes (a systemd timer) and, for each new commit:
1. waits until **both images exist** in the registry (CI publishes them only after every check passed);
2. refuses a commit whose new database migrations contain `DROP`, `TRUNCATE` or `DELETE` until you approve it (`approve <sha>` below);
3. takes a **backup first**, and does nothing if the backup fails;
4. runs `deploy.sh` (which pulls the images, migrates the database, restarts, reloads nginx, and waits until the services are healthy);
5. if the new version is **not healthy it rolls back** to the previous commit, never retries the bad commit, and emails you;
6. if even the rollback fails it **halts** and emails you that a human is needed.

Set the address that gets those emails (`MAIL_MODE=smtp` must already work):
`.venv/bin/python -m scripts.set_env DEPLOY_ALERT_EMAIL=you@example.org`. Add `DEPLOY_NOTIFY_SUCCESS=1` to be told about successful deploys too.

```
bash deploy/auto-deploy.sh status          # what is running, what is newest, and whether anything is paused or halted
bash deploy/auto-deploy.sh pause           # stop deploying (for example during an event); resume turns it on again
bash deploy/auto-deploy.sh approve <sha>   # allow a commit that contains destructive database SQL
bash deploy/auto-deploy.sh retry <sha>     # try again a commit that failed earlier
journalctl -u offerdesk-auto-deploy -n 50  # what it did
```
- **The first deployment on a new server is manual** (step 10): it needs the one-time Vault set-up. Automatic deploys start after it.
- **A deploy restarts the staff app and the portal**: staff and candidates may see a few seconds of interruption while it happens.
- **A rollback restores the code, not the database.** The backup taken just before is in `/var/backups/offerdesk`. The email lists any database change
  the failed version had made. Migrations should be additive (add columns and tables) so the previous code still works with them.
- **Anything merged to `main` goes live within minutes**, so the GitHub account is now the key to production: use two-factor sign-in or a passkey.
- To switch the destructive-SQL check off (not recommended): `sudo systemctl edit offerdesk-auto-deploy`, add the two lines
  `[Service]` and `Environment=AUTO_DEPLOY_ALLOW_DESTRUCTIVE=1`, save.
- If a release changes `deploy/systemd/*` or `deploy/server-setup.sh`, apply it by hand once: `bash deploy/server-setup.sh` (safe to re-run).

**Manual deploy and rollback** (still available; the same lock stops it from overlapping an automatic run):
`cd /opt/offer-desk && bash deploy/deploy.sh <full commit SHA>`. To roll back, run it with the previous SHA (it prints it, and keeps it in
`.git/previous-sha`). `deploy.sh` also tests and reloads nginx, so a changed nginx configuration takes effect (a broken one is refused and the
old one keeps running). If a release changed files under `vault/`, it prints a note: those are read only at start-up, so at a quiet moment run
`docker compose restart vault vault-unseal` (Vault comes back sealed and unseals itself within seconds).

## Day-to-day: people and devices
Two small programs, both run on the server from `/opt/offer-desk`. Neither needs you to edit a file by hand.

**Add or remove a staff member (used when Google login is enabled)**
```
cd /opt/offer-desk && .venv/bin/python -m scripts.staff_manager
```
Google login (`oauth2-proxy`) is ON by default (`REQUIRE_STAFF_LOGIN=true`, and `nginx` routes through `oauth2-proxy:4180`). To SIDELINE it for a private open demo only:
1. In `nginx/snippets/staff-common.conf`, change the `set $staff_upstream` line to `app:5000`.
2. Set `REQUIRE_STAFF_LOGIN=false` in `.env` (`.venv/bin/python -m scripts.set_env REQUIRE_STAFF_LOGIN=false`) and restart `app` and `nginx`. Turn this back on afterwards.

`staff_manager` asks for the email, then whether the person is a **TA** or the **approver**, shows what will change, and asks before applying.
- There can be many TAs but **only one approver**. A new approver *replaces* the old one (it asks you first).
- Nobody can be both. There is always at least one TA and one approver, so it refuses a change that would break that.
- It keeps `.env` and the Google login list in step, restarts the staff app, and records the change in the audit log.

**Give a laptop its certificate (required: strict mTLS is ON)**
```
cd /opt/offer-desk && .venv/bin/python -m scripts.cert_manager
```
Device-certificate enforcement (strict mTLS) is ON, on top of Google login (`oauth2-proxy` + `allowed-emails.txt` + `STAFF_TA_EMAILS`/`STAFF_APPROVER_EMAILS`): a laptop without a certificate from our device CA cannot even open the page. Set-up (and how to sideline it again for a private demo):
1. Ensure `certs/ca/ca.crt` exists (`bash deploy/make-certs.sh` if not done already) and issue `.p12` certs via `scripts.cert_manager`.
2. mTLS is switched on by three lines in `nginx/snippets/staff-common.conf` (`ssl_client_certificate`, `ssl_verify_client on;`, `ssl_verify_depth 1;`) plus the `ca.crt` mount in `docker-compose.yml`. Comment them out only to sideline it.
3. Keep `REQUIRE_DEVICE_CERT=true` in `.env` (`.venv/bin/python -m scripts.set_env REQUIRE_DEVICE_CERT=true`) and restart `app` and `nginx` after any change.

`scripts.cert_manager` asks for the CA passphrase, then prints a link that works **once**. Open it in a browser on a device that is on your Tailscale network
(or run `ssh -L 8765:127.0.0.1:8765 <user>@<server>` from your computer, start the tool with `--host 127.0.0.1`, and use the printed link).
On the page you type a name, and it shows the **expiry date** and the **password** (with a Copy button). Then:
- **Download .p12**, or **Download and delete from server**
- **Send by email** (the file only; the password is never in that email)
- **Send the password on WhatsApp** (opens WhatsApp with the message ready)
Send the file and the password by **different channels**. The tool closes itself after 20 idle minutes; **Finish and close** does it at once.
The list on the main page shows every certificate and when it expires, so you can re-issue before the year is up.

Good to know:
- Both gates are ON: Google login (`REQUIRE_STAFF_LOGIN=true`) and strict mTLS (`REQUIRE_DEVICE_CERT=true`). If BOTH were `false`, nothing would be checked on port 8443.
- Certificates last 365 days. A new laptop for the same person is a new certificate with a new name. Phones and tablets are not tested.
- The website padlock is a normal public certificate, so no CA has to be installed on the device.
- **When someone leaves or loses a laptop:** remove them with `staff_manager` (access ends immediately), and revoke the laptop's certificate with
  `python -m scripts.cert_revoke --name <device>` (it asks for the CA passphrase, rebuilds `certs/ca/ca.crl` and reloads nginx). The signed list is valid
  180 days: run `--rebuild` before then (live_verify warns at 30 days). To invalidate EVERY certificate, replace the CA.

## Never do this
- `docker compose down -v` deletes the Vault volume. Every case becomes unreadable for ever.
- Edit files in `/opt/offer-desk` by hand (the exceptions are `.env` and the login list, which `scripts.staff_manager` manages). Change the repository and redeploy.
- Leave `.env.before-*` backup files lying around when you share the folder: they are copies of `.env`. (They are never committed.)
- Put `.env`, anything under `certs/`, or `secrets/` into Git, a chat or an email.

## What the jobs do for you
| Job | When | What |
|---|---|---|
| `offerdesk-backup.timer` | every night 02:00 India time | database dump and Vault snapshot, 14 days kept |
| `offerdesk-auto-deploy.timer` | every 2 minutes | deploys a new tested commit (with backup first, rollback on failure) |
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
