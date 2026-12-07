# Branch `adding-security-features`: what was done (2 Dec 2026)

Source: the hardening plan you pasted (sections 1 to 3). Branched from `main` at `18bf4ca`.
**Nothing is committed or pushed.** This branch stays on the laptop. The live Azure system is not touched.
(Sections 3 and 4 below were written before you decided that. They are kept for reference only. Section 6 is the current state.)

## 1. Done in this branch (10 files changed)

| Plan item | What changed | Where |
|---|---|---|
| Lock down the staff dashboard: re-enable `REQUIRE_STAFF_LOGIN` and route nginx through oauth2-proxy | nginx now sends staff traffic to `http://oauth2-proxy:4180`. Switching it off is now done with `python -m scripts.staff_access login on|off` (see the section at the end). | `nginx/snippets/staff-common.conf` |
| | The app default is now **ON**. An unset variable means login is required (fail-secure). The compose default is `true` too. | `core/config.py`, `docker-compose.yml`, `.env.example` |
| | `live_verify` now expects login by default. Use `--no-require-staff-login` for a sidelined demo. | `scripts/live_verify.py` |
| | Docs no longer say login is sidelined. | `README.md`, `deploy/README.md`, `LIVE_DEMO_RUNBOOK.md` |
| Pin the WAF image | `owasp/modsecurity-crs:nginx@sha256:6978...0f26a`. This is the exact image you tested locally (built 19 Nov). | `docker-compose.yml` |
| Pin CI actions | All 6 actions (checkout, setup-python, setup-buildx, metadata, build-push, login) are pinned to commit SHAs. The tag is kept as a comment. | `.github/workflows/ci.yml` |
| Delete the stray empty `ca.key` | Removed. It was 0 bytes and git-ignored. The real CA key in `certs/ca-private/` is untouched. | project root |
| Tests follow the new default | One test asserted the old default ("defaults to False"). It now asserts True. | `phase6_check.py` |
| | The "sidelined opens as TA" test now asks for sidelined mode explicitly. | `phase6_check.py` |
| | New check: by default, a visitor with no identity is refused (403), not opened as TA. | `phase6_check.py` |
| | An empty `REQUIRE_STAFF_LOGIN` now means "not set", so it is ON. | `phase6_check.py` |

### Already true, nothing to change in the repo
- Postgres (5432), Vault (8200) and both nginx doors (8443, 8444) are bound to `127.0.0.1` in `docker-compose.yml`. Only the daemon-level and Azure NSG steps in the plan remain, and those are yours (section 3).

## 2. Verified

| Check | Result |
|---|---|
| `compileall` on all modules and checks | OK |
| LF line endings on changed files | OK |
| `docker compose config` (base and prod override) | OK |
| `nginx -t` (same method as CI, route through oauth2-proxy) | syntax ok, test successful |
| `phase3_check.py` | 73 passed, 0 failed |
| `phase4_check.py` | 122 passed, 0 failed |
| `phase5_check.py` (desk-check container) | 181 passed, 0 failed |
| `phase6_check.py` (desk-check container) | 246 passed, 0 failed |

**Not run here:** `deploy_scripts_check.py` and `admin_tools_check.py` (they need Linux, so CI will run them), `phase4_waf_check.py`, `live_verify` against the real hosts, and a real Google sign-in. The compose change for the WAF was checked only by `config`. It was not started.

## 3. For you to do (I cannot reach these from here)
1. **Funnel on 8443:** run `sudo tailscale funnel --tcp=8443 off` on the Azure VM, and `tailscale funnel status` on the laptop. With login ON, 8443 is gated by Google plus the allowlist, but turning Funnel off makes it private to your tailnet.
2. **Google OAuth secret:** in Google Cloud Console, confirm the client whose secret was pasted into Antigravity chat 3 is deleted or reset. Make sure Azure uses a valid client.
3. **Docker and the Azure firewall:** add `{"ip": "127.0.0.1"}` to `/etc/docker/daemon.json` on the VM (restart Docker afterwards), and check the NSG allows only what you need (ideally SSH only via Tailscale).
4. **Apply locally** after you review: `docker compose up -d --build app oauth2-proxy nginx waf`.

## 4. Before you merge (this auto-deploys)
- Azure's `/opt/offer-desk/.env` has no `REQUIRE_STAFF_LOGIN`, so the new default turns login **ON** there. Confirm Azure has a working `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, the right `OAUTH2_PROXY_REDIRECT_URL`, and your email in `oauth2-proxy/allowed-emails.txt`. If any of these is wrong you lose access to the dashboard. Recovery needs another PR, because the `proxy_pass` line is in git.
- Use a **Draft PR** first if you want to hold it. Auto-merge skips drafts.
- `deploy.sh` only pulls `app` and `portal`. The WAF digest takes effect when the compose file recreates `waf` on Azure. If Docker Hub's `nginx` tag has moved since 19 Nov, Azure may fetch a different image than the one you tested. Run `phase4_waf_check.py` there afterwards.

## 5. Not done, and why (plan sections 2 and 3)

| Item | Why not now |
|---|---|
| OpenBao replaces Vault (Raft storage, vTPM auto-unseal) | Changing the secrets engine and its storage can leave every existing case unreadable unless the data is migrated. It needs its own branch with a rehearsed migration. I also could not verify the vTPM auto-unseal claim. |
| OpenBao PKI plus nginx CRL (per-device revocation) | Depends on the OpenBao swap. |
| Private tailnet, Tailscale Grants, Tailscale SSH | Tailscale admin console and Azure NSG changes, not repo changes. |
| OpenBao Agent, SOPS + age, Fluent Bit, Rekor anchor, Restic | Each is a new service or workflow with its own design and tests. |
| CrowdSec | New service. See the memory note below. |
| Compose hardening (`cap_drop`, `read_only`, `no-new-privileges`, internal network) | Needs a restart of the running stack and testing per service. nginx, postgres and vault also need specific capabilities, so a blanket `cap_drop: ALL` would break them. |
| CI scanners (Bandit, Semgrep, pip-audit, Hadolint, Syft/Grype, Cosign) | Auto-merge means a new scanner that fails on existing code blocks every PR. Run each once to get a baseline, then gate. Cosign verification in `deploy.sh` can lock Azure out of deploys, so it needs its own test. |

**Memory:** `docker-compose.prod.yml` caps the containers at about 3.0 GiB of the 4 GiB VM. The RAM estimates in the plan add roughly 0.4 to 0.7 GiB, plus restic nightly. I could not verify those figures. Check them before adding services, or size the VM up first.

**Unverified claims in the pasted plan:** the "March 2026 Trivy tag-poisoning" incident, the OpenBao v2.7 feature list, and the RAM figures. I did not check them. Treat them as leads, not facts.

Suggested order for the rest: scanners (baseline first), then compose hardening one service at a time, then SOPS, Restic and Fluent Bit, then the OpenBao migration on its own branch.

## 6. Applied on the laptop (2 Dec, evening)

Your decisions: laptop only, the `desktop-no3oo55` Tailscale address, and the same Google client ID and secret already in your laptop `.env`. Nothing was committed.

**Checked (read-only):** the client ID and the secret ending `Ux77` in `.env` match the Google console screenshot. The redirect URI `https://desktop-no3oo55.tail686434.ts.net:8443/oauth2/callback` is registered in Google and set in `.env`.

**Applied to the running local stack**
- Rebuilt and recreated `app` and `waf` (WAF now runs the pinned digest). Reloaded nginx after `nginx -t` passed, so staff traffic goes through oauth2-proxy.
- **Compose hardening (new, in `docker-compose.yml`):** `cap_drop: [ALL]` and `no-new-privileges:true` on `app`, `portal` and `oauth2-proxy`. Recreated all three. Left nginx, WAF, Postgres and Vault alone, because they need specific capabilities.
- Replaced a stale comment that called the WAF tag "rolling".

**Verified on the laptop**
- Staff door `https://localhost:8443`: `/`, `/cases/new` and `/static/desk.css` give a 302 to Google, with the `desktop-no3oo55` callback in the request. `/oauth2/auth` gives 401.
- Forged `X-Forwarded-Email`, `X-Auth-Request-Email` and `X-Device-Verified` headers do not get in (still 302).
- Candidate portal on 8444 still answers (404 page for an unknown link). `phase4_waf_check.py`: 12 passed, 0 failed.
- `app`, `portal` and `oauth2-proxy` run with all capabilities dropped. `app` and `portal` report healthy. No errors in their logs.
- `live_verify --config-only`: 15 passed, 1 failed (the allowlist item below).

**Still open**
1. `nijjilnarula4@gmail.com` is in `STAFF_TA_EMAILS` or `STAFF_APPROVER_EMAILS` but not in `oauth2-proxy/allowed-emails.txt`, so Google login refuses it. I did not edit the allowlist. If it is your account, add it and run `docker compose restart oauth2-proxy`.
2. The Google secret ending `Ux77` is the one that was pasted into chat 3. It is still Enabled and is also the client the live Azure system uses (the console shows the `offerdesk` callback). Rotating it means adding a second secret in the console and updating Azure's `.env`. Do that when you decide to touch the live system.
3. Funnel on the laptop is on (the Tailscale page shows "Funnel"). With login ON, 8443 is protected by Google and the allowlist. To make it tailnet-only, run `tailscale funnel --tcp=8443 off`.
4. Test counts above (73 / 122 / 181 / 246) were taken before the compose hardening. The hardening only changes container settings, and `phase4_waf_check.py` was re-run after it.

## 7. Scanner baseline (run locally on 2 Dec; nothing added to CI)

Tools ran from a throwaway virtualenv outside the project, plus the Hadolint container. No project files were changed.

| Scanner | Result |
|---|---|
| pip-audit on `requirements.txt` | No known vulnerabilities |
| Bandit (app, core, db, desk, portal, scripts) | 30 findings: 0 High, 2 Medium, 28 Low. Both Mediums are false positives (details below). |
| Hadolint | `desk`: 1 warning (apt packages not version-pinned) and 1 info. `portal`: 1 warning (`CMD` not in JSON form) and 1 info. `app`: 1 warning (pip install without pinned versions). No errors. |

**The two Medium Bandit findings, reviewed**
- `core/tokens.py:99` (B608, string-built SQL): the only concatenation is the constant `" FOR UPDATE"`, chosen by a boolean. The token hash is passed as a bound `%s` parameter. Safe.
- `core/letters.py:319` (B610, "django extra"): `extra(cur, ...)` is a callback argument, not Django's `.extra()`. Safe.

**The 28 Low findings** are mostly expected: `subprocess` imports and calls for pdftotext, openssl and the cert tools (called with argument lists, not a shell), a few "hardcoded password" matches on names such as `offerdesk/otp_pepper` and `404`, and one `try/except/pass` in `core/cases.py:238`.

**If you later want these gated in CI (not done):**
- Bandit: fail only on High (`-lll`), which is clean today. Gating on Medium would need `# nosec` on the two false positives above.
- pip-audit: clean today, but new CVEs appear over time and would block unrelated PRs. Better as a scheduled or non-blocking job.
- Hadolint: fail only on `error` (clean today). The warnings are cosmetic and would need Dockerfile edits to clear.
- Not run: Semgrep, Syft/Grype on the built images, Cosign.

## 8. nginx hardening (2 Dec, laptop only; uncommitted)

**Change in `docker-compose.yml` (nginx service):**
- `cap_drop: [ALL]` plus `cap_add: [CHOWN, SETUID, SETGID]`. The master process starts as root only to drop to the `nginx` user. The ports are above 1024, so no `NET_BIND_SERVICE` is needed.
- `no-new-privileges:true`.
- `read_only: true` root filesystem. Three RAM-only tmpfs folders stay writable: `/var/cache/nginx` (64 MB, request-body and proxy temp files), `/run` (4 MB, pid file) and `/tmp` (16 MB). All three are `noexec,nosuid`.

**Verified on the recreated container**
- Runs with `readonly=true`, the capability set above, 0 restarts. Master is root, worker is `nginx`.
- Writing to `/etc/nginx` fails with "Read-only file system". The tmpfs folders are mounted.
- Staff door: `/` gives 302 (Google), `/oauth2/auth` gives 401. A 250 KB POST (forces a temp file) gives 302, so the tmpfs temp path works.
- Candidate door: unknown link gives 404. An oversized POST gives 413, as configured.
- Through the real Tailscale address `desktop-no3oo55.tail686434.ts.net`: staff :8443 gives 302 and portal :443 gives 404, both with a verified certificate.
- `phase4_waf_check.py`: 12 passed, 0 failed. `live_verify --config-only`: 15 passed, 1 failed (the same allowlist item as before).
- The only log noise: the entrypoint says "can not modify default.conf (read-only)". That file is not used. The one `[error]` line was my own deliberate oversized test.

**Rollback:** remove the added lines under `container_name: offerdesk-nginx` and run `docker compose up -d --force-recreate nginx`. A copy of the file from before this step is in the session scratchpad: `C:\Users\NIJJIL~1\AppData\Local\Temp\claude\a1bcc8b041bfa787\e1747d18-7684-4bc9-ba1d-503162d1ffb0\scratchpad\docker-compose.before-nginx-hardening.yml`.

**Not tested:** `docker-compose.prod.yml` merged config (checked earlier for the other three services, not re-run for this change), and nothing here has run on the Azure server.

## 9. WAF hardening (2 Dec, laptop only; uncommitted)

**Change in `docker-compose.yml` (waf service):** `cap_drop: [ALL]` and `no-new-privileges:true`.

**Why not read-only:** the image already runs as uid 101 (`nginx`) with zero capabilities, so the two settings above cost nothing. Its entrypoint generates about 30 files into `/etc/nginx`, `/etc/modsecurity.d` and `/opt/owasp-crs` on every start. A tmpfs over those folders would hide the image's own files, so a read-only root filesystem is not practical for this image. This is documented in a comment in the compose file.

**Verified on the recreated container**
- Healthy, 0 restarts, still running the pinned digest, no errors in its logs.
- Through the WAF: an unknown portal link gives 404 (the portal answered), a SQL-injection probe gives 403 and an XSS probe gives 403 (the WAF blocked both).
- `phase4_waf_check.py`: 12 passed, 0 failed. Through the Tailscale address the portal also answers 404.

**Rollback:** remove the added lines under `container_name: offerdesk-waf` and run `docker compose up -d --force-recreate waf`. A pre-change copy of the compose file is in the session scratchpad as `docker-compose.before-waf-hardening.yml`.

## 10. Postgres hardening (2 Dec, laptop only; uncommitted)

**Before changing anything:** a custom-format `pg_dump` (17 tables with data) and row counts (audit_log 8,087; candidate_cases 8; offer_draft_versions 3; template_masters 6). The dump is in the session scratchpad as `offerdesk-before-postgres-hardening.dump`. It holds encrypted case data and test metadata, so treat it as sensitive. It is not inside the project, so it cannot be committed. Copy it somewhere safe if you want to keep it, because the scratchpad can be cleaned up.

**Change in `docker-compose.yml` (postgres service):**
- `user: postgres`. The container now starts directly as the postgres user, which skips the image's root-then-drop-privileges step, so no capabilities are needed. The data folder was already owned by that user.
- `cap_drop: [ALL]` and `no-new-privileges:true`.
- `read_only: true` root filesystem. The data volume stays writable. Two small RAM folders are added: `/tmp` (64 MB) and `/var/run/postgresql` (2 MB, socket and pid file). The script rolled back automatically if the container was not healthy, and it did not need to.

**Verified**
- Healthy on the first try, 0 restarts, no fatal errors. The data volume was not modified. Row counts before and after are identical.
- Root filesystem write is refused ("Read-only file system"). Data folder write works.
- `app` and `portal` stayed healthy after the database restart. Staff door 302, portal 404.
- `phase3_check.py` 73/0, `phase4_check.py` 122/0, and in the containers `phase5_check.py` 181/0 and `phase6_check.py` 246/0.
- Postgres logs show "permission denied" lines only for statements the tests send deliberately (`UPDATE/DELETE audit_log`, `CREATE TABLE sneaky`, `UPDATE offer_draft_versions` and similar). They pass because the database refuses them, so the least-privilege rules still hold.

**Rollback:** remove the added lines under `container_name: offerdesk-postgres` and run `docker compose up -d --force-recreate postgres`. A pre-change copy of the compose file is in the scratchpad as `docker-compose.before-postgres-hardening.yml`. To restore data from the dump: `docker exec -i offerdesk-postgres pg_restore ...` (only if something ever corrupts the database).

**Not tested:** a full restart of the whole stack from cold (reboot of Docker Desktop), the prod compose merge, and anything on Azure. On the Azure VM the Postgres data volume may have a different owner, so check that before ever copying this setting there.

## 11. Vault hardening (laptop only, applied and tested)

**What changed** (`docker-compose.yml`, `vault` service): `cap_drop: [ALL]`, then `cap_add: IPC_LOCK, CHOWN, SETUID, SETGID, SETFCAP`, plus `no-new-privileges`.
Why those five: the image entrypoint chowns its folders (CHOWN), sets a file capability on the vault binary (SETFCAP; without it the container loops on "unable to set CAP_SETFCAP"), and steps down from root to the `vault` user (SETUID/SETGID). IPC_LOCK is kept because the binary carries it as a file capability. The vault process itself runs as user `vault`.
Not done: read-only root filesystem (not tried; the entrypoint writes at start-up and Vault holds the encryption keys, so the risk was not worth it). `vault-unseal` and `vault-init` were left alone.

**Safety net taken first:** Raft snapshot (`vault-before-hardening.snap` in the session scratchpad), copy of the old compose file (`docker-compose.before-vault-hardening.yml`), and a fingerprint of one real case.

**Result:** container healthy, `vault-unseal` unsealed it again by itself, 24 transit keys before and after, a real case ciphertext decrypts to the identical plaintext (sha256 compared, plaintext never printed). desk-check: phase5 181 passed, phase6 246 passed, WAF check 12 passed.
First attempt without SETFCAP failed (unhealthy); it was fixed by adding SETFCAP, nothing was lost.

**Roll back:** copy `docker-compose.before-vault-hardening.yml` over `docker-compose.yml`, then `docker compose up -d vault`.

## 12. Vault replaced by OpenBao, local cases removed (laptop only)

You asked for the OpenBao migration and said the old cases do not matter. Done on the laptop; **Azure still runs HashiCorp Vault and is untouched.**

- **Cases:** the 62 test cases in the laptop database were deleted (`DELETE FROM candidate_cases`; their dependent rows go with them). The audit log was left alone (it is append-only by design; 10,049 rows). Because the old Vault keys were not carried over, nothing can decrypt the old data anyway.
- **Engine:** `hashicorp/vault:1.18` replaced by `openbao/openbao` 2.7.3, pinned by digest. The service is still called `vault` and the app still uses its `VAULT_*` settings and the `hvac` library: OpenBao speaks the same API, so **no application code changed**.
- **Files changed:** `docker-compose.yml` (images, `bao` commands, `BAO_*` variables, new volume `baodata`, capabilities now only CHOWN/SETUID/SETGID, no IPC_LOCK or SETFCAP needed), `vault/config/vault.hcl` (paths `/openbao/...`), `vault/unseal.sh` (now plain `wget`, no 180 MB program), `scripts/vault_bootstrap.py`, `deploy/backup.sh`, and wording in `.env.example`, `deploy/README.md`.
- **Fresh start:** a new OpenBao was initialised by `python -m scripts.vault_bootstrap`. New unseal key and root token are in `.env` (old values are in the scratchpad copy `env.before-openbao`). A one-time backup file is in `secrets/` (gitignored): **put the key and token in your password manager, then delete it.** The old `vaultdata` volume is still there, unused, for rollback.
- **Tests after:** restart of OpenBao is unsealed again by the helper within seconds; desk-check phase5 181 passed, phase6 246 passed; WAF check 12 passed.
- **Memory:** OpenBao 37 MiB (Vault was 374), unseal helper 2 MiB (was 155). The stack is lighter than before.
- **Roll back:** copy `docker-compose.before-openbao.yml`, `unseal.before-openbao.sh`, `vault_bootstrap.before-openbao.py`, `backup.before-openbao.sh` and `env.before-openbao` (all in the session scratchpad) back, restore the `hvac`-based files via git (`git checkout -- vault scripts deploy`), and `docker compose up -d`. The old volume still holds the old keys, but the old cases were deleted from the database.

**Important before this ever reaches Azure:** Azure's Vault data cannot be read by OpenBao (Vault 1.18 is newer than OpenBao's fork point), and the deploy scripts here now call `bao`. Merging this branch as it is would break the live server. A real migration needs its own plan (export the cases, re-encrypt under new keys, cut over), and a decision from you. Not done, not tested on Azure.
(Update, section 14: the two Linux-only checks now run on this laptop through Docker and pass.)

## 13. The other extras (all opt-in, laptop only)

Details in `extras/README.md`. Started with `docker compose -f docker-compose.yml -f docker-compose.extras.yml --profile <logs|ids|backup> ...`.

- **Restic** backups: tested (backup, integrity check, restore identical to the original). `RESTIC_PASSWORD` was generated into `.env`; put it in your password manager. `deploy/backup.sh` could not run on Windows (path conversion), so I made the test files by hand.
- **Fluent Bit** logging: tested, one file with every container's log lines (about 5 MiB of RAM).
- **CrowdSec** detection: runs and parses nginx logs (about 50 MiB). **No alert fired in my test** because the test traffic comes from the Docker network, which it ignores. It needs the Docker socket (read-only). It sees only the staff door; the candidate door has `access_log off`.
- **SOPS + age**: tested round trip (`extras/sops/sops.sh`); `.env.enc` holds no readable secret. The age private key is `secrets/age.key` (gitignored): password manager.
- **Tailscale SSH and access rules**: only a **draft** policy file (`extras/tailscale/policy.example.hujson`). I cannot reach your tailnet; paste and preview it yourself.
- **CI**: two new workflows, **never run on GitHub**: `security-scan.yml` (pip-audit, Bandit, Hadolint; informational, cannot block anything) and `sign-images.yml` (Cosign keyless signing + Rekor log, separate from the publish job so it cannot stop a deploy). Actions pinned by SHA.
- **Compared with the plan:** OpenBao Agent, OpenBao PKI/CRL and Semgrep/Grype were done afterwards: section 14.

## 14. Fixes and the last three plan items (laptop only)

**Windows fixes**
- `deploy/backup.sh` now streams the OpenBao snapshot out of the container (no `docker cp`, no `/tmp` path rewritten by Git Bash). It runs on Windows now: dump + snapshot written, checksums verify, and restic backed up that real output. `deploy_scripts_check.py`'s fake docker was taught the new call.
- `admin_tools_check.py` uses bash, openssl and a fake docker script, so it can only run on Linux. On Windows it now says SKIP instead of crashing. New `scripts/run_linux_checks.sh` runs both Linux-only checks in a Linux container (same as CI): **deploy_scripts_check 101 passed, admin_tools_check 134 passed (1 skipped), 0 failed.**

**OpenBao PKI** (`extras/pki/pki.sh`): a certificate authority inside OpenBao (its key can never be read out), a `device` role for 30-day client certificates, and a CRL. `selftest` proved it: issue, verify OK, revoke, the CRL lists the serial, and `openssl verify -crl_check` says "certificate revoked". Lesson learned: after a revoke the CRL must be rebuilt (`pki/crl/rotate`), which the script now does. It is **not wired into nginx** (mTLS is sidelined); the header of the script says what nginx would need.

**OpenBao Agent** (`docker-compose.agent.yml` + `extras/agent/`): the Agent logs in with AppRole, renews the token (1-hour periodic token, dies within an hour if the Agent stops) and writes it to a file; the app and portal read it through the new optional `VAULT_TOKEN_FILE` setting (`core/config.py`, 3 new checks in phase6) and have no token in their environment. Proven: both containers healthy on the Agent's token, an encrypt/decrypt round trip from inside the app, and they stayed authenticated after OpenBao was restarted. Limit: the app reads the token once at start; if the Agent ever had to log in again (it normally just renews), restart the app. **I stopped the Agent afterwards: the stack is back on the normal setup**; to use it: `bash extras/agent/agent-setup.sh` then `docker compose -f docker-compose.yml -f docker-compose.agent.yml up -d`.

**Semgrep and Grype** (baseline run, now in `security-scan.yml`, still informational): Semgrep 3 findings, all in the old `app/` test folder (a Dockerfile with no `USER`, two hand-built-HTML warnings on values that are already escaped). Grype: 459 matches on the desk image and 240 on the portal image (Debian base packages), **none critical or high with a fix available**; the gate `--only-fixed --fail-on high` exits 0 on the desk image.

**Tests after all this:** phase5 181 passed, phase6 249 passed (3 new), WAF 12 passed, the compose files validate (also added as a CI step). Not run on GitHub: the two new workflows and the new CI step.

## 15. Staff manager menu (`python -m scripts.staff_manager`)

You hit two awkward things, both fixed (laptop only, tested):
- **Remove** now asks which kind of person (`[t]` a TA, `[a]` the approver), shows a **numbered list**, and you type the number. Removing the **only approver** (or only TA) no longer just refuses: it asks **who takes over** and does the swap in one step (new person in, old person out of `.env` **and** `oauth2-proxy/allowed-emails.txt`, so they lose access completely). `c` cancels at any prompt.
- **Leftovers** (an address in `allowed-emails.txt` with no role, like `nijjilnarula698@gmail.com` and `nijjlnarula@gmail.com` in your screen) are now **raised first, before the menu**. For each you must choose: `[t]` make TA, `[a]` make approver, `[r]` remove their access, or `[q]` quit. If several, you get only one restart question at the end.
- The command-line forms (`--add`, `--remove`, `--list`) behave as before (leftovers are still kept unless you remove them on purpose), so scripts are not affected.
- `scripts/staff_manager.py` changed; `admin_tools_check.py` has 11 new checks (section 5b): 145 passed, 0 failed (run through `scripts/run_linux_checks.sh`). I did **not** run the tool on your real `.env`: the leftovers will be offered to you the next time you start it.

## 16. Fix for the 502 after changing staff emails (laptop only, tested)

**Cause (reproduced here):** `scripts.staff_manager` recreates the login proxy (`oauth2-proxy`); Docker gives the new container a new address; nginx looked the old address up only once at start, so the staff door answered **502 Bad Gateway** until nginx was reloaded. On the laptop: before the fix, recreating the proxy turned `https://localhost:8443/` from 302 to 502.

**Fix:**
- `nginx/snippets/staff-common.conf` (used by the local door AND the live door): Docker's resolver (`127.0.0.11`, valid 5 s) and the upstream in a variable (`set $staff_upstream oauth2-proxy:4180; proxy_pass http://$staff_upstream;`), the same pattern the candidate door already used. After the fix, recreating the proxy gave **302 throughout, never a 502**. A bonus: nginx no longer needs the proxy to exist just to pass `nginx -t`. The `set $staff_upstream` line now lives in the generated `staff-access.conf` and is changed only with `python -m scripts.staff_access login on|off`.
- `scripts/staff_manager.py`: after a successful restart it also runs `docker exec offerdesk-nginx nginx -s reload`, and if that fails it prints the exact command to run by hand.
- `admin_tools_check.py`: 5 new checks (reload is called; failure prints the remedy; the snippet has the resolver, the variable, and no fixed host in `proxy_pass`). 150 passed, 0 failed; with the old snippet put back, **3 of them fail**, so the fix cannot silently regress.

**On Azure:** not changed (this is only on the branch). Until the fix is deployed there, after every staff change run on the server: `docker exec offerdesk-nginx nginx -s reload`.

## Round 2 additions (local branch only, nothing pushed)
- Network split: `data` became `staff_data` and `cand_data`; the portal cannot reach the staff app (checked by `network_check.py`, 16 checks).
- Strict mTLS ON on the staff door (`mtls_check.py`, 13 checks); `live_verify` defaults to login ON and mTLS ON (`--config-only`: 19 checks).
- Extras: Fluent Bit masking (token, e-mail, 10-digit phone) + rotation/retention; Restic with a configurable repository; CrowdSec via a read-only docker-socket-proxy; OpenBao Agent token file mode 0640 and `secret_id_ttl=720h`.
- Small fixes: postgres, nginx and oauth2-proxy pinned by digest; gitleaks download checked against its published sha256; Tailscale installed from its apt repository; optional Cosign check (`COSIGN_VERIFY=1`, default OFF) in `deploy/deploy.sh`; WAF comment moved to the waf service.
- Revocation (option A, chosen by the owner): `python -m scripts.cert_revoke --name <device>` records the serial in an openssl CA database, re-signs `certs/ca/ca.crl` and reloads nginx (`ssl_crl`). `revoke_check.py`: 15 checks. The list lasts 180 days (an expired list locks every device out); live_verify warns under 30 days.
- **ONE STEP LEFT FOR THE OWNER:** `python -m scripts.cert_revoke --rebuild` (asks for the CA passphrase) creates the first `certs/ca/ca.crl`. Until then nginx will not START on a restart of this branch (the running one is untouched). Allow-list: owner chose to keep all four accounts, nothing changed.

## Auto-unseal with OpenBao's static seal (no unseal key in .env)
- `vault/config/vault.hcl` now has `seal "static"` reading `file:///run/openbao-seal/unseal.key` (64 hex characters = 32 random bytes, made by `python -m scripts.gen_seal_key`, never by hand). The old config is kept as `vault/config/vault-shamir.hcl`.
- `docker-compose.yml`: the vault service mounts `${SEAL_KEY_DIR:-./secrets/seal}` read-only; `vault-unseal` is behind the profile `legacy-unseal` (old mode: `VAULT_CONFIG_FILE=./vault/config/vault-shamir.hcl` plus that profile).
- `scripts/vault_bootstrap.py`: with a static seal init returns a RECOVERY key (it cannot unseal): it goes only into the one-time 0600 backup under `secrets/`; only the root token goes to `.env`. `--force-new` kept. Old Shamir mode still works.
- `core/crypto.py`: the app fails closed with a clear message when OpenBao is sealed or unreachable.
- Migration Shamir to static was tried on a COPY of the laptop volume: it works (`sys/unseal` with `migrate: true`, then self-unseals on every restart, existing keys still encrypt/decrypt). The real laptop volume has NOT been migrated: that is your decision.
- Azure (written, not run on Azure): `extras/vtpm/seal_to_vtpm.sh`, `extras/vtpm/openbao-seal.service`, `extras/vtpm/README.md`. Tested only against a software TPM in a container.
- `scripts/seal_check.py`: 27 checks in a separate throw-away compose project.

### Laptop volume migrated to the static seal (2026-12-04)
The real laptop `baodata` volume was migrated from Shamir to the static seal (backups first: pg_dump, Raft snapshot, volume tar under `backups/seal-migration-*`). OpenBao now unseals itself on every restart; `VAULT_UNSEAL_KEY` is empty in `.env`; the old key is only a RECOVERY key (one-time note under `secrets/`, delete it after it is saved). `scripts/case_decrypt_check.py` (read-only) proves existing cases still decrypt: `docker exec -i offerdesk-app python - < scripts/case_decrypt_check.py`. Rollback: restore `backups/seal-migration-*/baodata-volume.tgz` into the volume and `env.before` as `.env`, with `VAULT_CONFIG_FILE=./vault/config/vault-shamir.hcl` and `--profile legacy-unseal`.

## Live switches for the device certificate and Google login (`scripts.staff_access`)
Replaces the old manual sideline steps (editing nginx lines, `.env` and the compose mount by hand).
- `python -m scripts.staff_access status | mtls on|off | login on|off`.
- A switch keeps three things in step: `.env` (`REQUIRE_DEVICE_CERT`, `REQUIRE_STAFF_LOGIN`), the generated `nginx/snippets/staff-access.conf` (`ssl_verify_client`, `ssl_crl` while on, and the target `oauth2-proxy:4180` or `app:5000`), and the running app (restarted). `staff-common.conf` includes the generated file and keeps all forged-header stripping.
- nginx is tested (`nginx -t`) before it is reloaded; a failed test restores the previous file and changes nothing else.
- Every switch writes an audit row (OS user, which switch, new state, no personal data). A switch that lowers security is refused if its audit row cannot be written.
- Both off is refused unless the command has `--i-understand-door-is-open` AND the environment has `ALLOW_OPEN_STAFF_DOOR=1`; when allowed it prints a loud warning.
- `status` reads the live nginx config and the running app, not just `.env`, flags any mismatch, and says "LOGIN OFF: everyone is treated as TA, approver steps unavailable." when login is off.
- Default for a fresh checkout and CI is both ON. The candidate door and every other control are unchanged.
- Tests: `scripts/staff_access_check.py` (35 checks: real behaviour through nginx in all four states, forged headers stripped in all four, both-off refusals, rollback, audit rows without personal data, ends with both ON). `live_verify` now also checks the generated file matches `.env` (23 checks became 24).
