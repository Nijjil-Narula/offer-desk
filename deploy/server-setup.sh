#!/usr/bin/env bash
# One-time preparation of a FRESH Ubuntu 24.04 server for Offer Desk. Safe to run again (each step checks first).
# Run it as your normal user (not root); it uses sudo where needed, from the project folder /opt/offer-desk:
#     bash /opt/offer-desk/deploy/server-setup.sh
# It does NOT open or close any firewall port, start the application, or create any secret.
set -euo pipefail

fail() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || fail "run this as your normal user, not as root"
# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] || fail "written for Ubuntu (this is ${PRETTY_NAME:-unknown})"
APP_DIR=/opt/offer-desk
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ "$here" = "$APP_DIR" ] || fail "the project must be cloned to $APP_DIR (it is in $here). See deploy/README.md, step 2."

echo "1/9  System updates"
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y

echo "2/9  Base packages"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg git jq openssl python3-venv python3-pip unattended-upgrades

echo "3/9  Docker from Docker's own repository (docker-compose.prod.yml needs Compose 2.24 or newer)"
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${UBUNTU_CODENAME:-$VERSION_CODENAME} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
  sudo apt-get update -y
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
sudo systemctl enable --now docker
sudo usermod -aG docker "$(id -un)"

echo "4/9  Log rotation for every container (so logs can never fill the disk)"
if [ ! -f /etc/docker/daemon.json ]; then
  echo '{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"5"}}' | sudo tee /etc/docker/daemon.json > /dev/null
  sudo systemctl restart docker
fi

echo "5/9  2 GB swap file (a safety net for memory spikes, for example while a PDF renders)"
if ! swapon --show | grep -q .; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile > /dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab > /dev/null
  echo 'vm.swappiness=10' | sudo tee /etc/sysctl.d/99-offerdesk.conf > /dev/null
  sudo sysctl -q -p /etc/sysctl.d/99-offerdesk.conf
fi

echo "6/9  Tailscale (how people reach the server: no inbound port has to be opened)"
if ! command -v tailscale > /dev/null 2>&1; then
  # From Tailscale's signed apt repository (no "curl | sh"): apt checks every package against their key.
  . /etc/os-release
  curl -fsSL "https://pkgs.tailscale.com/stable/${ID}/${VERSION_CODENAME}.noarmor.gpg" | sudo tee /usr/share/keyrings/tailscale-archive-keyring.gpg > /dev/null
  curl -fsSL "https://pkgs.tailscale.com/stable/${ID}/${VERSION_CODENAME}.tailscale-keyring.list" | sudo tee /etc/apt/sources.list.d/tailscale.list > /dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq tailscale
fi

echo "7/9  Automatic security updates, with a reboot at 03:00 India time when one is needed"
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | sudo tee /etc/apt/apt.conf.d/20auto-upgrades > /dev/null
printf 'Unattended-Upgrade::Automatic-Reboot "true";\nUnattended-Upgrade::Automatic-Reboot-Time "21:30";\n' | sudo tee /etc/apt/apt.conf.d/52offerdesk-reboot > /dev/null

echo "8/9  Python environment for the server-side tools (migrations, Vault set-up, device certificates)"
cd "$APP_DIR"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

echo "9/9  Scheduled jobs (installed but NOT started: you start them when everything works) and backup folder"
for unit in deploy/systemd/*.service deploy/systemd/*.timer; do
  sed "s/__DEPLOY_USER__/$(id -un)/g" "$unit" | sudo tee "/etc/systemd/system/$(basename "$unit")" > /dev/null
done
sudo systemctl daemon-reload
sudo install -d -m 700 -o "$(id -un)" -g "$(id -gn)" /var/backups/offerdesk

echo
echo "Server ready. IMPORTANT: log out and back in now (it activates your Docker permission), then continue with"
echo "step 3 in deploy/README.md."
