#!/usr/bin/env bash
# Runs the two Linux-only self-checks (deploy_scripts_check.py, admin_tools_check.py) inside a Linux container, so they really run
# on a Windows or Mac laptop instead of being skipped. Same as CI does. Needs only Docker. Nothing is written to the project folder.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export MSYS_NO_PATHCONV=1
docker run --rm -v "$PWD:/src:ro" python:3.12-slim bash -c '
  set -e
  apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq git >/dev/null 2>&1
  mkdir /w && cd /src && tar --exclude=./venv --exclude=./.git --exclude=./certs --exclude=./secrets --exclude=./backups -cf - . | tar -xf - -C /w && cd /w
  git init -q . && git config user.email t@t && git config user.name t
  pip install -q -r requirements.txt >/dev/null 2>&1
  rc=0
  for t in deploy_scripts_check admin_tools_check; do echo "== $t"; python $t.py 2>&1 | tail -3 | cut -c1-160; python $t.py >/dev/null 2>&1 || rc=1; done
  exit $rc'
