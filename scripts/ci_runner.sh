#!/usr/bin/env bash
# Runs a command the way GitHub's ubuntu-24.04 runner would: Ubuntu 24.04, a NON-root user (uid 1001, like the "runner" user), Python 3.12,
# the docker CLI + compose talking to your Docker, and a copy of the repo on a Linux-native volume (real Linux file permissions: a Windows
# bind mount hides the permission bugs CI finds). Sibling containers started by the checks see the same host paths.
#
#     bash scripts/ci_runner.sh 'python3 mtls_check.py'
#
# Needs only Docker. Nothing is written to the project folder; the volume is called offerdesk_ci_ws and is recreated on every run.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export MSYS_NO_PATHCONV=1
VOL=offerdesk_ci_ws
BASE=/var/lib/docker/volumes/$VOL/_data
docker build -q -t offerdesk-ci-runner - >/dev/null <<'DOCKERFILE'
FROM docker:27-cli AS dk
FROM ubuntu:24.04
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 python3-pip python3-venv git openssl curl ca-certificates sudo gnupg python-is-python3 python3-yaml \
      libpango-1.0-0 libpangoft2-1.0-0 poppler-utils fonts-dejavu-core >/dev/null && rm -rf /var/lib/apt/lists/*
COPY --from=dk /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dk /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN useradd -m -u 1001 runner && echo 'runner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/runner
DOCKERFILE
docker volume rm -f $VOL >/dev/null 2>&1 || true
docker volume create $VOL >/dev/null
# copy the working tree (tracked + untracked, minus secrets and heavy folders) into the volume as uid 1001, like actions/checkout does
tar --exclude=./venv --exclude=./.git --exclude=./certs --exclude=./secrets --exclude=./backups --exclude=./.env --exclude=./__pycache__ -cf - . | \
  docker run --rm -i -v $VOL:/v --user 0 --entrypoint sh offerdesk-ci-runner -c 'mkdir -p /v/repo /v/tmp && tar -xf - -C /v/repo && chown -R 1001:1001 /v'
docker run --rm --user 0 -v $VOL:$BASE -v /var/run/docker.sock:/var/run/docker.sock -e CI_CMD="$*" -e BASE=$BASE offerdesk-ci-runner bash -c '
  chmod 666 /var/run/docker.sock
  printf "%s
" "cd $BASE/repo" "export HOME=/home/runner TMPDIR=$BASE/tmp RUNNER_TEMP=$BASE/tmp CI=true GITHUB_ACTIONS=true" "git init -q ." "$CI_CMD" > $BASE/cmd.sh
  chown runner $BASE/cmd.sh
  exec su runner -c "bash $BASE/cmd.sh"'
