# LIVE DEMO RUNBOOK: Phase 6 on the internet through Tailscale Funnel (₹0, nothing relaxed)

Two doors, one laptop:

| Door | Public address | Path | Protection |
|---|---|---|---|
| Candidate portal | `https://<host>` (443) | Funnel ends TLS, sends HTTPS to nginx `:8444` | ModSecurity WAF, one-time link + email code, `__Host-od_session` cookie |
| Staff dashboard | `https://<host>:8443` | Funnel passes the **raw TCP** to nginx `:8443`; nginx ends the TLS itself with the real Let's Encrypt certificate | Google login (`REQUIRE_STAFF_LOGIN=true`, default ON); strict mTLS: a device certificate from our CA (`REQUIRE_DEVICE_CERT=true`, default ON) |

`<host>` is your Tailscale name, `<device>.<tailnet>.ts.net`. Nothing is published on any other port; port 10000 is never opened.

## What can and cannot be verified from outside
`scripts/live_verify.py` proves the staff door refuses a visitor without a device certificate (and one from another CA), that forged
identity headers change nothing, that a valid certificate is sent to Google with the exact callback URL, that the candidate door's
firewall blocks attacks, that nothing else is exposed, and that port 10000 is closed. It cannot prove Google login itself (needs a
person) or that an email arrives (needs your inbox).

## Known limits (keep these honest)
* **No real visitor IP on the staff door.** Raw TCP passthrough gives nginx no trustworthy forwarding header, so the audit log shows the local forwarder's address. The device-certificate fingerprint and the Google account identify the visit.
* **Revoking a device is manual and needs the CA passphrase.** `python -m scripts.cert_revoke --name <device>` revokes one certificate (nginx then refuses it) and reloads nginx. The signed list (`certs/ca/ca.crl`) is valid 180 days: rebuild it (`--rebuild`) before then or EVERY device is locked out. Also remove the owner with `scripts.staff_manager`. Replacing the CA invalidates all devices.
* **Vault unseal key is in `.env`** (demo trade-off; production uses Cloud KMS). Anyone who can read the project folder can unseal Vault.
* **Certificate Transparency:** the name of your device is published in a public log when `tailscale cert` runs.
* Tailscale certificates last 90 days: renew (step R below) or the staff door stops working.
