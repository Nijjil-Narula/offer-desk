#!/usr/bin/env bash
# Renews the real (Let's Encrypt, via Tailscale) certificate the staff door uses, and reloads nginx.
# Tailscale certificates last 90 days; a systemd timer runs this weekly so the staff door never silently expires.
# Needs root (tailscale cert) and Tailscale to be logged in. If anything fails, the OLD certificate stays in place.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail() { echo "ERROR: $*" >&2; exit 1; }
command -v tailscale >/dev/null || fail "tailscale is not installed"
command -v jq >/dev/null || fail "jq is not installed"
host="$(tailscale status --json | jq -r '.Self.DNSName // empty' | sed 's/\.$//')"
[ -n "$host" ] || fail "Tailscale is not logged in (no machine name). Run: sudo tailscale up"

mkdir -p certs/tailscale
tailscale cert --cert-file certs/tailscale/live.crt.new --key-file certs/tailscale/live.key.new "$host"
[ -s certs/tailscale/live.crt.new ] && [ -s certs/tailscale/live.key.new ] || fail "tailscale cert produced no files; kept the old certificate"
chmod 600 certs/tailscale/live.key.new

if [ -f certs/tailscale/live.crt ] && cmp -s certs/tailscale/live.crt.new certs/tailscale/live.crt; then
  rm -f certs/tailscale/live.crt.new certs/tailscale/live.key.new
  echo "Certificate for $host is unchanged."
  exit 0
fi
mv -f certs/tailscale/live.key.new certs/tailscale/live.key
mv -f certs/tailscale/live.crt.new certs/tailscale/live.crt
echo "Installed a new certificate for $host."
if docker ps --format '{{.Names}}' | grep -qx offerdesk-nginx; then
  docker exec offerdesk-nginx nginx -s reload
  echo "nginx reloaded."
else
  echo "nginx is not running yet; it will pick the certificate up when it starts."
fi
