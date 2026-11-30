#!/usr/bin/env bash
# Automatic deployment. A systemd timer runs this every 2 minutes (deploy/systemd/offerdesk-auto-deploy.timer).
#
#   bash deploy/auto-deploy.sh            run once (what the timer does)
#   bash deploy/auto-deploy.sh status     what is running, what is newest, and whether anything is paused or halted
#   bash deploy/auto-deploy.sh pause      stop deploying until you say resume
#   bash deploy/auto-deploy.sh resume     start again (also clears a HALT after you have fixed things)
#   bash deploy/auto-deploy.sh approve <sha>   allow ONE commit that contains destructive database SQL
#   bash deploy/auto-deploy.sh retry <sha>     try a commit again that was skipped after a failure
#
# What one run does:
#   1. asks GitHub for the newest commit on main; stops if it is already running
#   2. waits until BOTH published images for that commit exist (CI publishes them only after every check passed)
#   3. refuses a commit whose new migrations contain DROP / TRUNCATE / DELETE until you approve it
#   4. takes a backup first and stops if the backup fails
#   5. runs deploy/deploy.sh for that commit
#   6. if the new version is not healthy: rolls back to the previous commit, never retries the bad one, and emails you
#   7. if even the rollback fails: HALTS (does nothing more) and emails you that a human is needed
# The first deployment on a new server stays manual (it needs the one-time Vault set-up): see deploy/README.md.
set -uo pipefail

GITDIR=".git"
log() { echo "[auto-deploy $(date -u +%H:%M:%S)] $*"; }
state() { echo "$GITDIR/auto-deploy-$1"; }
short() { echo "${1:0:8}"; }
env_get() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r'; }
owner() { git remote get-url origin | sed -E 's#.*github\.com[:/]([^/]+)/.*#\1#' | tr '[:upper:]' '[:lower:]'; }

# alert <key> <subject> <body>: always logged; emailed once per distinct key (no mail storm every 2 minutes)
alert() {
  local key="$1" subject="$2" body="$3"
  log "ALERT: $subject"
  printf '%s\n' "$body" | sed 's/^/    /'
  if [ "$(cat "$(state alerted)" 2>/dev/null || true)" = "$key" ]; then
    log "(this alert was already sent; not emailing again)"
    return 0
  fi
  if .venv/bin/python -m scripts.notify_admin "$subject" "$body" > /dev/null 2>&1; then
    echo "$key" > "$(state alerted)"
  fi
  return 0
}

images_ready() {
  local sha="$1" o img
  o="$(owner)"
  for img in desk portal; do
    docker manifest inspect "ghcr.io/$o/offer-desk/$img:$sha" > /dev/null 2>&1 || return 1
  done
}

# Prints the destructive statements found in the migrations this update adds (comments are ignored).
destructive_sql() {
  local from="$1" to="$2" f hits
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    hits="$(git show "$to:$f" 2>/dev/null | sed 's/--.*$//' | grep -Eio 'drop[[:space:]]+(table|column|schema|database)|truncate|delete[[:space:]]+from|alter[[:space:]]+table[^;]*[[:space:]]drop[[:space:]]' | sort -u | tr '\n' ';')"
    [ -z "$hits" ] || echo "$(basename "$f"): $hits"
  done < <(git diff --name-only --diff-filter=AM "$from" "$to" -- db/migrations/ 2> /dev/null | grep '\.sql$' || true)
}

applied_migrations() { grep -E '^applied +[0-9]' "$1" 2> /dev/null | awk '{print "  - " $2}' || true; }

cmd_status() {
  local cur latest st="up to date"
  cur="$(cat "$GITDIR/deployed-sha" 2> /dev/null || echo none)"
  latest="$(git ls-remote origin "refs/heads/${AUTO_DEPLOY_BRANCH:-main}" 2> /dev/null | cut -f1)"
  echo "Running now      : $cur"
  echo "Newest on GitHub : ${latest:-(cannot reach GitHub)}"
  if [ -f "$(state halted)" ]; then
    st="HALTED: $(cat "$(state halted)")"
  elif [ -f "$(state paused)" ]; then
    st="paused"
  elif [ -n "$latest" ] && [ "$latest" != "$cur" ]; then
    if grep -qx "$latest" "$(state failed)" 2> /dev/null; then st="newest commit FAILED before and is skipped (waiting for a newer one)"
    elif images_ready "$latest"; then st="update ready: will deploy on the next run"
    else st="waiting for CI to publish the images for the newest commit"; fi
  fi
  echo "State            : $st"
  [ -s "$(state failed)" ] && { echo "Skipped (failed) : $(tr '\n' ' ' < "$(state failed)")"; }
  command -v journalctl > /dev/null 2>&1 && { echo; echo "Recent runs:"; journalctl -u offerdesk-auto-deploy -n 12 --no-pager -o cat 2> /dev/null | sed 's/^/  /'; }
  return 0
}

run_once() {
  [ -f "$(state halted)" ] && { log "HALTED (needs a human): $(cat "$(state halted)"). After fixing, run: bash deploy/auto-deploy.sh resume"; return 0; }
  [ -f "$(state paused)" ] && { log "paused"; return 0; }
  [ -f .env ] || { log "no .env here: not a configured server"; return 0; }

  exec 9> "$GITDIR/deploy.lock"
  flock -n 9 || { log "another deploy is running; skipping this run"; return 0; }

  local current latest
  current="$(cat "$GITDIR/deployed-sha" 2> /dev/null || echo none)"
  if [ "$current" = "none" ]; then
    log "nothing has been deployed yet. The FIRST deployment is manual (bash deploy/deploy.sh <sha>); automatic ones follow after it."
    return 0
  fi
  latest="$(git ls-remote origin "refs/heads/${AUTO_DEPLOY_BRANCH:-main}" 2> /dev/null | cut -f1)"
  if ! [[ "$latest" =~ ^[0-9a-f]{40}$ ]]; then
    log "cannot read the newest commit from GitHub right now; will try again next run"
    return 0
  fi
  [ "$latest" = "$current" ] && return 0
  if grep -qx "$latest" "$(state failed)" 2> /dev/null; then
    log "$(short "$latest") failed earlier and is skipped; waiting for a newer commit (or: bash deploy/auto-deploy.sh retry $latest)"
    return 0
  fi
  git fetch --quiet origin 2> /dev/null || { log "git fetch failed; will try again next run"; return 0; }
  if ! git merge-base --is-ancestor "$current" "$latest" 2> /dev/null; then
    alert "not-descendant:$latest" "Automatic deploy REFUSED: main does not contain the running version" \
      "The newest commit on main ($(short "$latest")) does not descend from the version running now ($(short "$current")). Was history rewritten? Nothing was changed. Check GitHub, then deploy by hand with deploy/deploy.sh."
    return 0
  fi
  if ! images_ready "$latest"; then
    log "$(short "$latest") is new, but CI has not published its images yet (still running, or it failed): waiting"
    return 0
  fi

  if [ "${AUTO_DEPLOY_ALLOW_DESTRUCTIVE:-}" != "1" ] && [ "$(cat "$(state approved)" 2> /dev/null || true)" != "$latest" ]; then
    local bad
    bad="$(destructive_sql "$current" "$latest")"
    if [ -n "$bad" ]; then
      alert "needs-approval:$latest" "Automatic deploy WAITING for your approval: $(short "$latest") changes the database destructively" \
        "These new migrations contain statements that delete data:
$bad
A backup is taken before every automatic deploy, but a person should decide this one. If it is intended, run on the server:
  bash deploy/auto-deploy.sh approve $latest
The running version ($(short "$current")) is untouched."
      return 0
    fi
  fi

  log "new tested version $(short "$latest") (running $(short "$current")): backing up first"
  if ! bash deploy/backup.sh; then
    alert "backup-failed:$latest" "Automatic deploy STOPPED: the pre-deploy backup failed" \
      "Version $(short "$latest") is ready, but the backup that must come first failed, so nothing was changed. Running: $(short "$current"). It retries every 2 minutes; check:  docker ps  and  bash deploy/backup.sh"
    return 1
  fi

  local out rc
  out="$(mktemp)"
  OFFERDESK_LOCK_HELD=1 bash deploy/deploy.sh "$latest" 2>&1 | tee "$out"
  rc="${PIPESTATUS[0]}"
  if [ "$rc" -eq 0 ]; then
    log "deployed $(short "$latest")"
    [ "$(env_get DEPLOY_NOTIFY_SUCCESS)" = "1" ] && alert "deployed:$latest" "Offer Desk deployed $(short "$latest")" "The new version is running and healthy (previous: $(short "$current"))."
    rm -f "$out"
    return 0
  fi

  echo "$latest" >> "$(state failed)"
  local migs db_note=""
  migs="$(applied_migrations "$out")"
  [ -n "$migs" ] && db_note="
Database changes made by this version were NOT undone:
$migs
(a backup from just before the deploy is in /var/backups/offerdesk)"
  log "deploy of $(short "$latest") FAILED: rolling back to $(short "$current")"
  local rb
  rb="$(mktemp)"
  OFFERDESK_LOCK_HELD=1 bash deploy/deploy.sh "$current" 2>&1 | tee "$rb"
  if [ "${PIPESTATUS[0]}" -eq 0 ]; then
    alert "rolled-back:$latest" "Automatic deploy ROLLED BACK: $(short "$latest") was not healthy" \
      "Version $(short "$latest") failed its health check and was rolled back. The system is running $(short "$current") again.$db_note
That commit will not be retried. Fix it on GitHub and merge; the next green commit deploys automatically.
Details:  journalctl -u offerdesk-auto-deploy -n 100"
    rm -f "$out" "$rb"
    return 1
  fi
  echo "rollback to $(short "$current") failed after $(short "$latest") failed" > "$(state halted)"
  alert "halted:$latest" "Automatic deploy HALTED: the server needs a human" \
    "Version $(short "$latest") failed and the rollback to $(short "$current") ALSO failed. Automatic deploys are halted.$db_note
On the server:  cd /opt/offer-desk && docker compose ps && docker compose logs --tail 100
Then deploy a version you trust by hand:  bash deploy/deploy.sh <sha>
and re-enable with:  bash deploy/auto-deploy.sh resume"
  rm -f "$out" "$rb"
  return 2
}

dispatch() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." || return 1
  case "${1:-run}" in
    run) run_once ;;
    status) cmd_status ;;
    pause) : > "$(state paused)"; echo "Automatic deploys are PAUSED. Resume with: bash deploy/auto-deploy.sh resume" ;;
    resume) rm -f "$(state paused)" "$(state halted)"; echo "Automatic deploys are ON again." ;;
    approve)
      [[ "${2:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: bash deploy/auto-deploy.sh approve <40-character sha>"; return 2; }
      echo "$2" > "$(state approved)"; echo "Approved $(short "$2"): it will deploy on the next run." ;;
    retry)
      [[ "${2:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: bash deploy/auto-deploy.sh retry <40-character sha>"; return 2; }
      if [ -f "$(state failed)" ]; then grep -vx "$2" "$(state failed)" > "$(state failed).tmp" || true; mv "$(state failed).tmp" "$(state failed)"; fi
      echo "$(short "$2") will be tried again on the next run." ;;
    *) echo "usage: bash deploy/auto-deploy.sh [run|status|pause|resume|approve <sha>|retry <sha>]"; return 2 ;;
  esac
}

dispatch "$@"; exit $?
