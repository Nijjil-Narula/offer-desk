#!/usr/bin/env bash
# Seal the OpenBao auto-unseal key to this VM's vTPM (tpm2-tools). Written for the Azure VM; NOT part of the deploy scripts; run it BY HAND, as root.
#
#   sudo ./seal_to_vtpm.sh              make a NEW 32-byte key and seal it (first time)
#   sudo ./seal_to_vtpm.sh --restore    the vTPM was reset: type the key from your password manager (hidden) and seal it again
#   sudo /usr/local/sbin/offerdesk-seal unseal    (what the systemd unit runs at every boot; you do not run this by hand)
#
# What ends up where:
#   /etc/offerdesk-seal/seal.pub, seal.priv   the key, ENCRYPTED by the vTPM (root only, 0600). Useless on any other machine / any other vTPM.
#   /run/openbao-seal/unseal.key              (tmpfs, 0400, written at every boot by the unit) the plaintext key OpenBao reads. Never on disk.
#   the password manager                      ONE copy of the key, put there by YOU once (the script shows no secret on the screen).
# NOTHING secret is printed. The plaintext key exists only (a) in a private tmpfs folder for the length of this script and (b) in one file
# you copy into your password manager; that file is shredded the moment you confirm.
set -euo pipefail
umask 077

SEAL_DIR="${OFFERDESK_SEAL_DIR:-/etc/offerdesk-seal}"          # holds the sealed blobs
RUN_DIR="${OFFERDESK_SEAL_RUN_DIR:-/run/openbao-seal}"         # the tmpfs folder OpenBao reads (mounted into the vault container)
HELPER=/usr/local/sbin/offerdesk-seal
OPENBAO_UID_GID="${OPENBAO_UID_GID:-100:1000}"                 # the user the openbao container steps down to (it must be able to read the key)
TPM_DEV=/dev/tpmrm0

die() { echo "ERROR: $*" >&2; exit 1; }
WORK=""                                                         # a private tmpfs folder for the TPM context files and the key; always removed on exit
cleanup() { [ -n "$WORK" ] && rm -rf "$WORK"; return 0; }
trap cleanup EXIT
mkwork() { WORK="$(mktemp -d /dev/shm/offerdesk-seal.XXXXXX)"; }

need() {
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
  for c in tpm2_createprimary tpm2_create tpm2_load tpm2_unseal openssl; do command -v "$c" > /dev/null 2>&1 || die "$c not found. Install it:  sudo apt-get install -y tpm2-tools openssl"; done
  # TPM2TOOLS_TCTI is only set by someone who deliberately uses another TPM (a software TPM for testing). On Azure it is unset.
  if [ -z "${TPM2TOOLS_TCTI:-}" ]; then
    [ -c "$TPM_DEV" ] || die "$TPM_DEV is missing. This VM has no (visible) vTPM: use a Trusted Launch / vTPM-enabled VM size and image. NOT continuing."
  fi
}

# the primary key is re-derived from the TPM's owner seed every time: nothing to store, the same template gives the same key
primary() {
  tpm2_flushcontext -t > /dev/null 2>&1 || true                 # free leftover transient objects (the kernel resource manager /dev/tpmrm0 does this itself; harmless there)
  tpm2_createprimary -C o -g sha256 -G ecc -c "$1/primary.ctx" > /dev/null
}

unseal_to() {   # unseal_to <out file>   (uses $WORK for the context files)
  primary "$WORK"
  tpm2_load -C "$WORK/primary.ctx" -u "$SEAL_DIR/seal.pub" -r "$SEAL_DIR/seal.priv" -c "$WORK/seal.ctx" > /dev/null
  tpm2_flushcontext -t > /dev/null 2>&1 || true
  tpm2_unseal -c "$WORK/seal.ctx" -o "$1"
}

cmd_unseal() {
  need
  [ -r "$SEAL_DIR/seal.pub" ] && [ -r "$SEAL_DIR/seal.priv" ] || die "no sealed key in $SEAL_DIR. Run seal_to_vtpm.sh first (or --restore)."
  mkwork
  mkdir -p "$RUN_DIR"
  mountpoint -q "$RUN_DIR" || mount -t tmpfs -o size=1m,mode=0755,nosuid,nodev,noexec tmpfs "$RUN_DIR"
  local tmp="$RUN_DIR/.unseal.$$"
  ( umask 0277; unseal_to "$tmp" ) || { rm -f "$tmp"; die "the vTPM refused to unseal the key (was the vTPM reset or the VM re-created? use seal_to_vtpm.sh --restore)"; }
  [ "$(stat -c %s "$tmp")" -eq 64 ] || { rm -f "$tmp"; die "the unsealed key has an unexpected size (expected 64 hex characters)"; }
  chown "$OPENBAO_UID_GID" "$tmp"; chmod 0400 "$tmp"
  mv -f "$tmp" "$RUN_DIR/unseal.key"
  echo "openbao-seal: key unsealed from the vTPM into $RUN_DIR/unseal.key (tmpfs, 0400)"
}

cmd_seal() {   # cmd_seal [--restore]
  need
  if [ -e "$SEAL_DIR/seal.pub" ] && [ "${1:-}" != "--restore" ]; then
    die "$SEAL_DIR/seal.pub already exists: a NEW key would lock you out of the existing OpenBao data. To seal the SAME key again use --restore."
  fi
  mkdir -p "$SEAL_DIR"; chmod 0700 "$SEAL_DIR"
  mkwork
  local t="$WORK"
  local key="$t/unseal.key"
  if [ "${1:-}" = "--restore" ]; then
    [ -t 0 ] || die "--restore needs a terminal (the key is typed hidden)"
    local typed; read -r -s -p "Paste the key from your password manager (64 hex characters; nothing is shown): " typed; echo
    [[ "$typed" =~ ^[0-9a-fA-F]{64}$ ]] || die "that is not 64 hex characters"
    printf '%s' "${typed,,}" > "$key"; typed=""
  else
    openssl rand -hex 32 | tr -d '\n' > "$key"                 # 32 random bytes as 64 hex characters (what scripts/gen_seal_key.py makes too)
  fi
  [ "$(stat -c %s "$key")" -eq 64 ] || die "internal error: the key is not 64 characters"

  primary "$t"
  tpm2_create -C "$t/primary.ctx" -i "$key" -u "$t/seal.pub" -r "$t/seal.priv" > /dev/null      # a "sealed data" object: only this vTPM can open it
  install -m 0600 -o root -g root "$t/seal.pub" "$SEAL_DIR/seal.pub"
  install -m 0600 -o root -g root "$t/seal.priv" "$SEAL_DIR/seal.priv"

  # prove it BEFORE trusting it: unseal and compare (hashes only; nothing is printed)
  unseal_to "$t/check.key" || die "the sealed blob could not be unsealed again: nothing was installed; try again"
  [ "$(sha256sum < "$key")" = "$(sha256sum < "$t/check.key")" ] || die "the unsealed key differs from the original: nothing was installed"
  install -m 0755 "$0" "$HELPER"                                # the systemd unit runs this copy: ExecStart=$HELPER unseal

  if [ "${1:-}" != "--restore" ]; then
    local once=/root/offerdesk-seal-key-COPY-ONCE.txt
    install -m 0600 "$key" "$once"
    echo "Sealed. The key (and ONLY here, once) is in the file:  $once"
    echo "  1. open it:   sudo cat $once      (one line of 64 characters)"
    echo "  2. copy that line into your password manager under 'OpenBao auto-unseal key'"
    echo "  3. come back here and press Enter: the file is then shredded"
    if [ -t 0 ]; then read -r -p "Press Enter once the key is saved in the password manager... " _; else echo "no terminal: shred it yourself:  sudo shred -u $once"; exit 0; fi
    shred -u "$once"
    echo "Plaintext copy shredded."
  fi
  echo "Done. Next (see extras/vtpm/README.md): install the unit, set SEAL_KEY_DIR=$RUN_DIR in .env, reboot test."
}

case "${1:-}" in
  unseal)    cmd_unseal ;;
  --restore) cmd_seal --restore ;;
  "")        cmd_seal ;;
  *)         die "usage: seal_to_vtpm.sh [--restore]" ;;
esac
