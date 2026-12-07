#!/usr/bin/env bash
# A certificate authority (CA) run by OpenBao's PKI engine, for the device certificates (mTLS, currently sidelined by REQUIRE_DEVICE_CERT=false).
# The CA's private key is created INSIDE OpenBao and can never be read out (the openssl CA in deploy/make-certs.sh keeps ca.key on disk).
# It also publishes a CRL (certificate revocation list), so a lost laptop's certificate can be revoked.
#   extras/pki/pki.sh setup           once: enable the engine, create the CA, the role and the CRL settings
#   extras/pki/pki.sh issue NAME      issue a 30-day client certificate -> certs/bao-devices/NAME.{crt,key}   (certs/ is gitignored)
#   extras/pki/pki.sh revoke SERIAL   revoke a certificate (serial as printed by `issue`, with colons)
#   extras/pki/pki.sh crl             print the current CRL (revoked serials)
#   extras/pki/pki.sh selftest        setup + issue + verify + revoke + check the CRL, then clean up. Proves it works.
# Uses the root token from .env (an admin job, like scripts/vault_bootstrap.py). Needs the stack running (docker compose up -d vault).
# NOT wired into nginx: to enforce, nginx would need `ssl_client_certificate` = the CA from `pki/ca/pem` and `ssl_crl` = the CRL file, refreshed by cron.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export MSYS_NO_PATHCONV=1
OPENSSL_IMG="alpine/openssl:latest"
TOKEN="$(grep -E '^VAULT_DEV_ROOT_TOKEN=' .env | head -1 | cut -d= -f2- | tr -d '\r"')"
[ -n "$TOKEN" ] || { echo "VAULT_DEV_ROOT_TOKEN is not in .env" >&2; exit 1; }
bao() { docker compose exec -T -e BAO_TOKEN="$TOKEN" vault bao "$@"; }
openssl_() { docker run --rm -i -v "$PWD/certs/bao-devices:/d" -w /d "$OPENSSL_IMG" "$@"; }
OUT=certs/bao-devices

setup() {
  bao secrets list | grep -q '^pki/' || bao secrets enable -path=pki -max-lease-ttl=87600h pki >/dev/null
  if ! bao read -field=certificate pki/cert/ca >/dev/null 2>&1; then
    bao write -field=certificate pki/root/generate/internal common_name="TCF Offer Desk device CA" issuer_name=device-ca key_type=ec key_bits=256 ttl=87600h >/dev/null
  fi
  bao write pki/config/urls issuing_certificates="http://vault:8200/v1/pki/ca" crl_distribution_points="http://vault:8200/v1/pki/crl" >/dev/null
  bao write pki/config/crl expiry=72h auto_rebuild=true >/dev/null
  bao write pki/roles/device allow_any_name=true enforce_hostnames=false server_flag=false client_flag=true key_type=ec key_bits=256 max_ttl=720h ttl=720h >/dev/null
  echo "PKI ready: CA 'TCF Offer Desk device CA', role 'device' (client certificates, 30 days), CRL enabled"
}
issue() {
  name="$1"; mkdir -p "$OUT"
  json="$(bao write -format=json pki/issue/device common_name="$name")"
  printf '%s' "$json" | python -c "import sys,json; d=json.load(sys.stdin)['data']; open('$OUT/$name.crt','w',newline='\n').write(d['certificate']+'\n'); open('$OUT/$name.key','w',newline='\n').write(d['private_key']+'\n'); open('$OUT/ca.crt','w',newline='\n').write(d['issuing_ca']+'\n'); print(d['serial_number'])"
  chmod 600 "$OUT/$name.key" 2>/dev/null || true
}
crl() { docker compose exec -T vault wget -q -O - http://127.0.0.1:8200/v1/pki/crl/pem; }

case "${1:-}" in
  setup) setup ;;
  issue) [ -n "${2:-}" ] || { echo "usage: pki.sh issue NAME" >&2; exit 1; }; echo "serial: $(issue "$2")"; echo "wrote $OUT/$2.crt and $OUT/$2.key (CA: $OUT/ca.crt)" ;;
  revoke) [ -n "${2:-}" ] || { echo "usage: pki.sh revoke SERIAL" >&2; exit 1; }; bao write pki/revoke serial_number="$2" >/dev/null; bao read pki/crl/rotate >/dev/null; echo "revoked $2 (CRL rebuilt)" ;;
  crl) crl | openssl_ crl -noout -text 2>/dev/null || { mkdir -p "$OUT"; crl > "$OUT/crl.pem"; openssl_ crl -in crl.pem -noout -text; } ;;
  selftest)
    setup; mkdir -p "$OUT"; n="selftest-$$"
    serial="$(issue "$n")"; echo "issued $n serial $serial"
    openssl_ verify -CAfile ca.crt "$n.crt" | sed 's/^/  /'
    crl > "$OUT/crl.pem"
    echo "  before revoke: CRL lists the serial? $(openssl_ crl -in crl.pem -noout -text | grep -ci "$(echo "$serial" | tr -d ':')" || true)"
    bao write pki/revoke serial_number="$serial" >/dev/null; bao read pki/crl/rotate >/dev/null    # rebuild the CRL now instead of waiting
    crl > "$OUT/crl.pem"
    echo "  after revoke:  CRL lists the serial? $(openssl_ crl -in crl.pem -noout -text | grep -ci "$(echo "$serial" | tr -d ':')" || true)"
    echo "  verify with CRL check (must FAIL as revoked):"; openssl_ verify -crl_check -CAfile ca.crt -CRLfile crl.pem "$n.crt" 2>&1 | sed 's/^/    /' || true
    rm -f "$OUT/$n.crt" "$OUT/$n.key" "$OUT/crl.pem" ;;
  *) sed -n 2,13p "$0"; exit 1 ;;
esac
