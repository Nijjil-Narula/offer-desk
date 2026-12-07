# OpenBao auto-unseal on Azure with the VM's vTPM

Status: **written and tested only against a software TPM (swtpm) in a Linux container. Never run on Azure, never added to `deploy/*`.** Run it by hand, once, on the VM.

## What this gives you, and what it does not

OpenBao reads a 32-byte key from `/run/openbao-seal/unseal.key` at start-up and unseals itself (`seal "static"` in `vault/config/vault.hcl`). On the laptop that file is `secrets/seal/unseal.key`. On Azure the key is **sealed to the VM's vTPM**: only the encrypted blobs (`seal.pub`, `seal.priv`) are on disk, and the plaintext exists only in a tmpfs file that the systemd unit recreates at every boot.

**Protects against:** a stolen or copied disk snapshot, an image copy, a backup, a leaked `.env`. None of them can open the Vault data, because the key is not in any of them and the blob only opens on this vTPM.

**Does NOT protect against:**
- **root on the running VM.** Root can read the tmpfs file (or ask the vTPM to unseal again). Anyone who gets root on the live machine gets the key.
- **the VM being re-created or the vTPM being reset.** The blob then no longer opens. You need the copy in the password manager (see Recovery).
- **losing the key.** If the key is gone from both the vTPM and the password manager, the Vault data, and so every encrypted case, **cannot be recovered, even from backups**.
- anyone who can read the key *while you copy it* into the password manager. Do it once, on a terminal you trust.

## Prerequisites (check before anything else)

```bash
ls -l /dev/tpmrm0                    # must exist. If not, the VM has no vTPM: use a Trusted Launch / vTPM-enabled VM
sudo apt-get install -y tpm2-tools   # then: command -v tpm2_createprimary tpm2_create tpm2_load tpm2_unseal
```
`openssl` and `shred` (coreutils) are also used. OpenBao must already be on the static-seal configuration (this branch's `vault/config/vault.hcl`) and the existing data migrated to it (see "Existing Vault data" below).

## Setup (once, by hand, as root)

```bash
cd /opt/offerdesk                                  # wherever the project is
sudo ./extras/vtpm/seal_to_vtpm.sh                 # makes the key, seals it, installs /usr/local/sbin/offerdesk-seal
#   -> it tells you which file holds the key ONCE. Copy that single line into the password manager,
#      then press Enter: the file is shredded.
sudo cp extras/vtpm/openbao-seal.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now openbao-seal.service
systemctl status openbao-seal.service              # active (exited); journal says "key unsealed from the vTPM"
echo 'SEAL_KEY_DIR=/run/openbao-seal' | sudo tee -a .env   # compose mounts this folder read-only into the vault container
docker compose up -d vault                         # (or: docker compose restart vault)
```
`seal_to_vtpm.sh` refuses to run twice (a new key would lock you out of existing data). It prints no secret.

## Reboot test (do this BEFORE you rely on it)

1. `sudo reboot`
2. After boot: `systemctl status openbao-seal` is `active (exited)`; `ls -l /run/openbao-seal/unseal.key` shows `-r-------- 100 1000`.
3. `docker exec offerdesk-vault bao status | grep -E "Seal Type|Sealed"` shows `static` and `false` **with nobody typing anything**.
4. The app works (a draft can be opened).
5. Failure test (optional, on a spare moment): `sudo systemctl stop openbao-seal` then `sudo systemctl restart docker`. Docker must **refuse to start** (the unit is a hard requirement of it) and the journal must say why. Then `sudo systemctl start openbao-seal docker`.

If `/dev/tpmrm0` is missing, or the vTPM refuses the blob, the unit **fails and Docker does not start**. That is deliberate: OpenBao is never started sealed behind your back.

## Recovery if the vTPM resets (VM re-created, vTPM state lost)

Symptom: `systemctl status openbao-seal` is failed, the journal says "the vTPM refused to unseal the key".

```bash
sudo ./extras/vtpm/seal_to_vtpm.sh --restore       # asks for the key from your password manager (typed hidden), seals it to the NEW vTPM
sudo systemctl restart openbao-seal.service
sudo systemctl start docker
```
`--restore` checks the blob unseals to exactly the key you typed before it installs anything. It seals the **same** key, so existing Vault data opens again. (It needs an existing copy in the password manager: that is why step 1 of the setup matters.)

## Existing Vault data (migrating a Vault that still uses an unseal key in `.env`)

Tested on a copy of the laptop volume (it works: OpenBao enters migration mode, accepts the old Shamir key with `migrate`, and then unseals itself on every restart). The old unseal key becomes the **recovery** key after the migration, so keep it in the password manager. Outline (take a Raft snapshot and a copy of `.env` first; it needs a short downtime):
1. create the key file / sealed blob, mount it, switch to the static `vault.hcl`
2. start `vault`: it reports "Seal Migration in Progress" and stays sealed
3. send the old unseal key once with `migrate: true` to `sys/unseal`; then remove `VAULT_UNSEAL_KEY` from `.env`
Do this on Azure only when you migrate Azure from HashiCorp Vault to OpenBao (that is a separate, bigger job: OpenBao cannot read Vault's data directly).

## Files
- `seal_to_vtpm.sh`: creates/restores the key and seals it (`tpm2_createprimary`, `tpm2_create`; `tpm2_load` + `tpm2_unseal` to verify and at boot).
- `openbao-seal.service`: runs before Docker, unseals into the tmpfs `/run/openbao-seal/unseal.key` (0400, owner uid 100 = the OpenBao user in its container), fails loudly.
- The blobs live in `/etc/offerdesk-seal/` (root, 0600).

## Optional hardening (not enabled)
Binding the blob to PCR values (a `tpm2_createpolicy` with PCR 7) would also refuse a modified boot chain. It is left out because a routine kernel or firmware update can change those values and lock you out at boot; add it only with a tested recovery plan.
