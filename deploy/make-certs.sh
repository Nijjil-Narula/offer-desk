#!/usr/bin/env bash
# Creates the certificates nginx needs and the repository does not ship:
#   certs/ca-private/ca.key   passphrase-protected key of the staff device CA. It signs staff device certificates.
#                             It must NEVER leave this server and must never be committed.
#   certs/ca/ca.crt           the public half: nginx uses it to check staff device certificates.
#   certs/server/server.pem   self-signed certificate for nginx's local TLS (the public name comes from Tailscale).
# Run once, from anywhere, as the user that owns the project folder. It refuses to replace an existing CA, because that
# would invalidate every staff device certificate already handed out.
#
# For automated tests only:  OFFERDESK_CA_PASS='...' bash deploy/make-certs.sh   (skips the prompt)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail() { echo "ERROR: $*" >&2; exit 1; }
command -v openssl >/dev/null || fail "openssl is not installed"
[ -e certs/ca-private/ca.key ] && fail "a CA already exists (certs/ca-private/ca.key). Refusing to replace it."

if [ -z "${OFFERDESK_CA_PASS:-}" ]; then
  read -rsp "Choose a passphrase for the CA key (at least 12 characters; keep it in your password manager): " p1; echo
  read -rsp "Repeat it: " p2; echo
  [ "$p1" = "$p2" ] || fail "the two passphrases differ"
  [ "${#p1}" -ge 12 ] || fail "use at least 12 characters"
  OFFERDESK_CA_PASS=$p1
fi
export OFFERDESK_CA_PASS

umask 077
mkdir -p certs/ca certs/ca-private certs/server certs/clients
chmod 700 certs/ca-private

openssl genrsa -aes256 -passout env:OFFERDESK_CA_PASS -out certs/ca-private/ca.key 4096 2>/dev/null
openssl req -x509 -new -sha256 -days 1825 -key certs/ca-private/ca.key -passin env:OFFERDESK_CA_PASS \
  -subj "/O=TCF Offer Desk/CN=TCF Offer Desk Device CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out certs/ca/ca.crt
openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 825 \
  -keyout certs/server/server-key.pem -out certs/server/server.pem \
  -subj "/O=TCF Offer Desk/CN=offerdesk-local" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
chmod 644 certs/ca/ca.crt certs/server/server.pem
chmod 600 certs/ca-private/ca.key certs/server/server-key.pem
unset OFFERDESK_CA_PASS

echo "Created:"
echo "  certs/ca-private/ca.key   (BACK THIS UP, with its passphrase, in your password manager. Never commit it.)"
echo "  certs/ca/ca.crt"
echo "  certs/server/server.pem and server-key.pem"
echo "The CA is valid for 5 years. Next: issue a device certificate with  .venv/bin/python -m scripts.issue_device_cert --name <device>"
