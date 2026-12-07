"""Self-check for the server scripts: deploy/auto-deploy.sh, deploy/deploy.sh, deploy/backup.sh and scripts/notify_admin.py.

It runs the REAL scripts against stand-in `git`, `docker` and Python programs (a bench), so every situation can be forced:
images that exist or not, a version that is unhealthy, a backup that fails, a locked deploy, destructive SQL.
Needs bash and flock (Linux). No database, no network, no Docker.   Run:  python deploy_scripts_check.py"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
A, B, C = "a" * 40, "b" * 40, "c" * 40
OWNER = "nijjil-narula"
SECRET_ROOT, SECRET_APP = "hvs.SECRETROOTTOKEN0123456789", "hvs.SECRETAPPTOKEN9876543210"
PASSED = FAILED = 0
ALL_CALLS: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


DOCKER = r'''#!/usr/bin/env bash
echo "docker $* [IMAGE_TAG=${IMAGE_TAG:-}]" >> "$RIG/calls.log"
case "$1" in
  manifest) case ",${FAKE_IMAGES:-}," in *",$3,"*) exit 0;; esac; exit 1;;
  inspect)
    if [ "${FAKE_ALL_UNHEALTHY:-}" = 1 ] || { [ -n "${FAKE_BAD_SHAS:-}" ] && case ",$FAKE_BAD_SHAS," in *",${IMAGE_TAG:-none},"*) true;; *) false;; esac; }; then
      echo starting
    elif [ -n "${FAKE_DOWN_CONTAINER:-}" ] && [ "${4:-}" = "$FAKE_DOWN_CONTAINER" ]; then
      echo exited
    elif [ "${3:-}" = "{{.State.Status}}" ]; then
      echo running
    else
      echo healthy
    fi;;
  ps) [ "${FAKE_NGINX:-}" = 1 ] && echo offerdesk-nginx; exit 0;;
  exec)
    case "$*" in
      *"nginx -t"*) [ "${FAKE_NGINX_TEST_FAIL:-}" = 1 ] && exit 1; exit 0;;
      *pg_dump*) [ "${FAKE_BACKUP_FAIL:-}" = 1 ] && exit 1; head -c 5000 /dev/urandom;;
      *"raft snapshot save"*) head -c 3000 /dev/urandom;;   # backup.sh streams the snapshot out of the container
      *"pg_restore --list"*) cat > /dev/null;;
    esac;;
  cp) head -c 3000 /dev/urandom > "$3";;
esac
exit 0
'''
GIT = r'''#!/usr/bin/env bash
echo "git $*" >> "$RIG/calls.log"
case "$1" in
  ls-remote) [ -n "${FAKE_LATEST:-}" ] && printf '%s\trefs/heads/main\n' "$FAKE_LATEST"; exit 0;;
  fetch) [ "${FAKE_FETCH_FAIL:-}" = 1 ] && exit 1; exit 0;;
  cat-file) [ "${FAKE_NO_COMMIT:-}" = 1 ] && exit 1; exit 0;;
  remote) echo "https://github.com/Nijjil-Narula/offer-desk.git";;
  merge-base) [ "${FAKE_NOT_ANCESTOR:-}" = 1 ] && exit 1; exit 0;;
  checkout) exit 0;;
  diff)
    if [ "$2" = "--quiet" ]; then exit "${FAKE_REQ_CHANGED:-0}"; fi
    case "$*" in
      *db/migrations*) printf '%s\n' ${FAKE_MIGRATION_FILES:-};;
      *) printf '%s\n' ${FAKE_CHANGED_FILES:-};;
    esac; exit 0;;
  show) f="${2#*:}"; [ -f "$FAKE_SHOW_DIR/$(basename "$f")" ] && cat "$FAKE_SHOW_DIR/$(basename "$f")"; exit 0;;
esac
exit 0
'''
PYTHON = r'''#!/usr/bin/env bash
echo "python $* [IMAGE_TAG=${IMAGE_TAG:-}]" >> "$RIG/calls.log"
case "$1 $2" in
  "-m scripts.notify_admin") [ "${FAKE_NOTIFY_FAIL:-}" = 1 ] && exit 1
    printf 'SUBJECT: %s\nBODY:\n%s\n=====\n' "$3" "$4" >> "$RIG/notify.log"; exit 0;;
  "-m db.migrate")
    [ -n "${FAKE_MIGRATE_FAIL_SHA:-}" ] && [ "${IMAGE_TAG:-}" = "$FAKE_MIGRATE_FAIL_SHA" ] && { echo "migration failed" >&2; exit 1; }
    [ -n "${FAKE_MIGRATIONS:-}" ] && [ "${IMAGE_TAG:-}" = "${FAKE_MIGRATE_ON:-}" ] && printf 'applied  %s\n' $FAKE_MIGRATIONS
    exit 0;;
esac
exit 0
'''
PIP = '#!/usr/bin/env bash\necho "pip $*" >> "$RIG/calls.log"\nexit 0\n'


class Rig:
    """One isolated fake server directory with the real scripts in it."""

    def __init__(self, deployed: str | None = A, notify_success: bool = False):
        self.root = Path(tempfile.mkdtemp(prefix="rig-"))
        self.repo, self.bin = self.root / "repo", self.root / "bin"
        (self.repo / "deploy").mkdir(parents=True)
        (self.repo / ".git").mkdir()
        (self.repo / ".venv" / "bin").mkdir(parents=True)
        (self.root / "show").mkdir()
        self.bin.mkdir()
        for f in ("deploy.sh", "auto-deploy.sh", "backup.sh"):
            shutil.copyfile(HERE / "deploy" / f, self.repo / "deploy" / f)
        for name, body in (("docker", DOCKER), ("git", GIT)):
            self._exe(self.bin / name, body)
        self._exe(self.repo / ".venv" / "bin" / "python", PYTHON)
        self._exe(self.repo / ".venv" / "bin" / "pip", PIP)
        (self.repo / "docker-compose.yml").write_text("")
        (self.repo / "docker-compose.prod.yml").write_text("")
        (self.repo / "requirements.txt").write_text("")
        env = (f"POSTGRES_USER=od\nPOSTGRES_DB=offerdesk\nVAULT_DEV_ROOT_TOKEN={SECRET_ROOT}\nVAULT_APP_TOKEN={SECRET_APP}\n"
               f"DEPLOY_ALERT_EMAIL=admin@example.org\n" + ("DEPLOY_NOTIFY_SUCCESS=1\n" if notify_success else ""))
        (self.repo / ".env").write_text(env)
        if deployed:
            (self.repo / ".git" / "deployed-sha").write_text(deployed + "\n")
        self.calls, self.notes_file, self.backups = self.root / "calls.log", self.root / "notify.log", self.root / "backups"
        self.calls.write_text("")

    @staticmethod
    def _exe(path: Path, body: str) -> None:
        path.write_text(body)
        path.chmod(0o755)

    def images(self, *shas: str, only: str | None = None) -> str:
        names = [only] if only else ["desk", "portal"]
        return ",".join(f"ghcr.io/{OWNER}/offer-desk/{n}:{s}" for s in shas for n in names)

    def run(self, *args: str, script: str = "auto-deploy.sh", **env) -> SimpleNamespace:
        e = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", RIG=str(self.root), BACKUP_DIR=str(self.backups),
                 HEALTH_TRIES="2", HEALTH_SLEEP="0", FAKE_SHOW_DIR=str(self.root / "show"))
        e.update({k: v for k, v in env.items() if v is not None})
        p = subprocess.run(["bash", f"deploy/{script}", *args], cwd=self.repo, env=e, capture_output=True, text=True, timeout=90)
        ALL_CALLS.append(self.calls.read_text())
        return SimpleNamespace(rc=p.returncode, out=p.stdout + p.stderr)

    @property
    def deployed(self) -> str:
        f = self.repo / ".git" / "deployed-sha"
        return f.read_text().strip() if f.exists() else ""

    @property
    def log(self) -> str:
        return self.calls.read_text()

    @property
    def notes(self) -> str:
        return self.notes_file.read_text() if self.notes_file.exists() else ""

    def count(self, needle: str) -> int:
        return self.log.count(needle)

    def clear(self) -> None:
        self.calls.write_text("")

    def state(self, name: str) -> Path:
        return self.repo / ".git" / f"auto-deploy-{name}"

    def state_text(self, name: str) -> str:
        f = self.state(name)
        return f.read_text() if f.exists() else ""

    def done(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def up_calls(rig: Rig) -> list[str]:
    return [line for line in rig.log.splitlines() if " up -d " in line and "docker compose" in line]


def section_basics() -> None:
    print("\n1. Automatic deploy: when it must do nothing")
    r = Rig()
    x = r.run(FAKE_LATEST=A)
    check("already up to date: silent, no Docker call at all", x.rc == 0 and x.out.strip() == "" and r.count("docker") == 0, x.out)
    r.done()
    r = Rig(deployed=None)
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("on a server with no deployment yet it refuses: the FIRST deployment is manual", "FIRST deployment is manual" in x.out and r.count("docker") == 0 and not up_calls(r), x.out)
    r.done()
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES="")
    check("new commit but CI has not published the images: waits, no backup, no deploy, no email",
          x.rc == 0 and "has not published its images" in x.out and r.count("pg_dump") == 0 and not up_calls(r) and r.notes == "", x.out)
    r.done()
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B, only="desk"))
    check("only ONE of the two images exists (CI half-finished): still waits", "has not published its images" in x.out and not up_calls(r))
    r.done()
    r = Rig()
    x = r.run(FAKE_LATEST="")
    check("GitHub unreachable (no answer): says so, changes nothing, exit code 0", x.rc == 0 and "cannot read the newest commit" in x.out and not up_calls(r), x.out)
    r.done()
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_FETCH_FAIL="1", FAKE_IMAGES=r.images(B))
    check("git fetch failing is treated as 'try again next run'", "fetch failed" in x.out and not up_calls(r) and r.deployed == A)
    r.done()
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_NOT_ANCESTOR="1")
    check("a main that does not contain the running version (history rewritten) is REFUSED and you are emailed",
          not up_calls(r) and r.deployed == A and "REFUSED" in r.notes and r.count("pg_dump") == 0, x.out)
    r.done()


def section_success() -> None:
    print("\n2. Automatic deploy: the normal path")
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    log = r.log
    check("a tested commit is deployed", x.rc == 0 and r.deployed == B, x.out[-300:])
    check("the BACKUP happens BEFORE anything is changed", "pg_dump" in log and "pull app portal" in log and log.index("pg_dump") < log.index("pull app portal") < log.index(" up -d "), log[:400])
    pulls = [line for line in log.splitlines() if "docker compose" in line and " pull" in line]
    check("only our two images are pulled (never postgres, vault or nginx by surprise)", len(pulls) == 1 and "pull app portal" in pulls[0], str(pulls))
    check("the deploy runs for exactly that commit and the migration step ran", f"IMAGE_TAG={B}" in log and "db.migrate" in log)
    check("the backup files exist and are non-empty", len(list(r.backups.glob("db-*.dump"))) == 1 and len(list(r.backups.glob("vault-*.snap"))) == 1)
    check("success is not emailed by default", r.notes == "")
    r.clear()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("the next run finds nothing to do", x.out.strip() == "" and not up_calls(r))
    r.done()
    r = Rig(notify_success=True)
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("with DEPLOY_NOTIFY_SUCCESS=1 you get a short email on success", "SUBJECT: Offer Desk deployed bbbbbbbb" in r.notes, r.notes)
    r.done()
    r = Rig()
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_REQ_CHANGED="1")
    check("when requirements.txt changed, the server's Python tools are refreshed first", "pip install" in r.log)
    r.done()
    r = Rig()
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_REQ_CHANGED="0")
    check("and not otherwise", "pip install" not in r.log)
    r.done()
    r = Rig()
    r.run(FAKE_LATEST=C, FAKE_IMAGES=r.images(B, C))
    check("when several commits landed, it goes straight to the newest", r.deployed == C and f"IMAGE_TAG={B}" not in r.log)
    r.done()


def section_failures() -> None:
    print("\n3. Automatic deploy: a bad release")
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BACKUP_FAIL="1")
    check("a failed backup STOPS the deploy before anything changes", x.rc == 1 and r.deployed == A and not up_calls(r), x.out[-200:])
    check("and emails you once", r.notes.count("SUBJECT:") == 1 and "backup" in r.notes)
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BACKUP_FAIL="1")
    check("every 2 minutes it retries, but does NOT send the same email again", r.notes.count("SUBJECT:") == 1)
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("once the backup works, the deploy goes ahead", r.deployed == B)
    r.done()

    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BAD_SHAS=B)
    ups = up_calls(r)
    check("an unhealthy new version is ROLLED BACK to the previous commit", r.deployed == A and len(ups) == 2 and f"IMAGE_TAG={B}" in ups[0] and f"IMAGE_TAG={A}" in ups[1], str(ups))
    check("the exit code says it failed (so systemd shows it)", x.rc == 1)
    check("you are emailed: rolled back, still running the old version, will not retry", "ROLLED BACK" in r.notes and "will not be retried" in r.notes and "aaaaaaaa" in r.notes)
    check("the bad commit is remembered as failed", B in r.state_text("failed"))
    r.clear()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BAD_SHAS=B)
    check("the next run does NOT try the failed commit again", not up_calls(r) and "failed earlier and is skipped" in x.out and r.count("pg_dump") == 0, x.out)
    x = r.run(FAKE_LATEST=C, FAKE_IMAGES=r.images(B, C), FAKE_BAD_SHAS=B)
    check("a newer commit (the fix) IS deployed automatically", r.deployed == C, x.out[-200:])
    r.run("retry", B)
    check("'retry <sha>' puts a failed commit back in play", B not in r.state_text("failed") and r.state("failed").exists())
    r.done()

    r = Rig()
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BAD_SHAS=B, FAKE_MIGRATIONS="011_new_table.sql", FAKE_MIGRATE_ON=B)
    check("the alert lists the database changes the failed version had made (they are NOT undone by a rollback)",
          "011_new_table.sql" in r.notes and "NOT undone" in r.notes, r.notes)
    r.done()

    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_MIGRATE_FAIL_SHA=B)
    check("a migration that fails never touches the running containers (migrate runs before the restart)",
          len([u for u in up_calls(r) if f"IMAGE_TAG={B}" in u]) == 0 and r.deployed == A, x.out[-300:])
    r.done()

    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_ALL_UNHEALTHY="1")
    check("if even the ROLLBACK fails it HALTS and says a human is needed", x.rc == 2 and r.state("halted").exists() and "HALTED" in r.notes and "needs a human" in r.notes, x.out[-200:])
    r.clear()
    x = r.run(FAKE_LATEST=C, FAKE_IMAGES=r.images(C))
    check("while halted it does NOTHING, however many new commits arrive", not up_calls(r) and r.count("docker") == 0 and "HALTED" in x.out, x.out)
    r.run("resume")
    x = r.run(FAKE_LATEST=C, FAKE_IMAGES=r.images(C))
    check("after 'resume' it works again", r.deployed == C and not r.state("halted").exists(), x.out[-200:])
    r.done()

    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BAD_SHAS=B, FAKE_NOTIFY_FAIL="1")
    check("a broken mail setup never stops the rollback itself", r.deployed == A and x.rc == 1)
    r.done()


def section_controls() -> None:
    print("\n4. Automatic deploy: pause, lock, status, approval of destructive SQL")
    r = Rig()
    r.run("pause")
    r.clear()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("paused: it does nothing", "paused" in x.out and r.count("docker") == 0)
    r.run("resume")
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("resumed: it deploys", r.deployed == B)
    r.done()

    r = Rig()
    lock = r.repo / ".git" / "deploy.lock"
    holder = subprocess.Popen(["flock", "-x", str(lock), "sleep", "20"], start_new_session=True)
    time.sleep(0.5)
    try:
        x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
        check("while another deploy holds the lock the automatic run skips quietly", x.rc == 0 and "another deploy is running" in x.out and not up_calls(r) and r.count("pg_dump") == 0, x.out)
        y = r.run(B, script="deploy.sh")
        check("a MANUAL deploy is refused while the lock is held (no overlap, ever)", y.rc == 1 and "another deploy is running" in y.out and not up_calls(r), y.out)
    finally:
        os.killpg(holder.pid, signal.SIGKILL)
        holder.wait()
    time.sleep(0.2)
    y = r.run(B, script="deploy.sh", FAKE_IMAGES=r.images(B))
    check("once the lock is free a manual deploy works", y.rc == 0 and r.deployed == B, y.out[-200:])
    r.done()

    r = Rig()
    (r.root / "show" / "011_drop.sql").write_text("-- remove the old table\nDROP TABLE old_things;\n")
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_MIGRATION_FILES="db/migrations/011_drop.sql")
    check("a migration with DROP TABLE WAITS for your approval: nothing changes", r.deployed == A and not up_calls(r) and r.count("pg_dump") == 0, x.out)
    check("you are emailed with the file name and the exact command to approve", "WAITING for your approval" in r.notes and "011_drop.sql" in r.notes and f"approve {B}" in r.notes)
    r.run("approve", B)
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_MIGRATION_FILES="db/migrations/011_drop.sql")
    check("after 'approve <sha>' that commit deploys", r.deployed == B)
    r.done()
    for label, sql, expect in (("DELETE FROM", "DELETE FROM things WHERE id < 5;", False), ("TRUNCATE", "TRUNCATE audit_copy;", False),
                               ("ALTER TABLE ... DROP COLUMN", "ALTER TABLE things DROP COLUMN old;", False),
                               ("ALTER TABLE ... ADD COLUMN", "ALTER TABLE things ADD COLUMN extra int;", True),
                               ("CREATE TABLE", "CREATE TABLE new_things (id int);", True),
                               ("only a comment that mentions drop table", "-- later: drop table old_things\nCREATE INDEX i ON things(id);", True)):
        r = Rig()
        (r.root / "show" / "012_x.sql").write_text(sql + "\n")
        r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_MIGRATION_FILES="db/migrations/012_x.sql")
        check(f"migration with '{label}': {'deploys automatically' if expect else 'waits for approval'}", (r.deployed == B) == expect, r.notes[:120])
        r.done()
    r = Rig()
    (r.root / "show" / "011_drop.sql").write_text("DROP TABLE old_things;\n")
    r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_MIGRATION_FILES="db/migrations/011_drop.sql", AUTO_DEPLOY_ALLOW_DESTRUCTIVE="1")
    check("the destructive-SQL check can be switched off on purpose", r.deployed == B)
    r.done()

    print("\n5. Automatic deploy: status")
    r = Rig()
    x = r.run("status", FAKE_LATEST=A)
    check("status: up to date", "Running now      : " + A in x.out and "State            : up to date" in x.out, x.out)
    x = r.run("status", FAKE_LATEST=B, FAKE_IMAGES="")
    check("status: waiting for CI", "waiting for CI" in x.out)
    x = r.run("status", FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("status: update ready", "update ready" in x.out)
    r.state("failed").write_text(B + "\n")
    x = r.run("status", FAKE_LATEST=B, FAKE_IMAGES=r.images(B))
    check("status: a failed newest commit is reported as skipped", "FAILED before and is skipped" in x.out and "Skipped (failed)" in x.out)
    r.run("pause")
    x = r.run("status", FAKE_LATEST=B)
    check("status: paused", "State            : paused" in x.out)
    r.state("halted").write_text("test reason\n")
    x = r.run("status", FAKE_LATEST=B)
    check("status: halted, with the reason", "HALTED: test reason" in x.out)
    x = r.run("approve", "nonsense")
    y = r.run("retry", "nonsense")
    z = r.run("frobnicate")
    check("bad arguments are refused with a usage line", x.rc == 2 and y.rc == 2 and z.rc == 2 and "usage" in x.out + y.out + z.out)
    r.done()


def section_deploy_sh() -> None:
    print("\n6. deploy.sh (also used by the automatic run)")
    r = Rig()
    r.run(B, script="deploy.sh", FAKE_IMAGES=r.images(B), FAKE_NGINX="1", FAKE_CHANGED_FILES="vault/vault.hcl nginx/nginx.conf")
    log = r.log
    check("nginx is TESTED and then reloaded (a broken config is refused, the old one keeps running)", "nginx -t" in log and "nginx -s reload" in log and log.index("nginx -t") < log.index("nginx -s reload"))
    r.done()
    r = Rig()
    x = r.run(B, script="deploy.sh", FAKE_IMAGES=r.images(B), FAKE_CHANGED_FILES="vault/vault.hcl")
    check("the vault/ note is printed", "files under vault/ changed" in x.out, x.out[-300:])
    check("the previous version is recorded for rollback (.git/previous-sha) and the new one in deployed-sha",
          (r.repo / ".git" / "previous-sha").read_text().strip() == A and r.deployed == B)
    r.done()
    r = Rig()
    x = r.run(B, script="deploy.sh", FAKE_NGINX="1", FAKE_NGINX_TEST_FAIL="1")
    check("a broken nginx configuration FAILS the deploy loudly (never silently ignored)", x.rc != 0 and "nginx -s reload" not in r.log)
    r.done()
    r = Rig()
    x = r.run(B, script="deploy.sh", FAKE_BAD_SHAS=B)
    check("an unhealthy deploy fails and names the previous version for rollback", x.rc == 1 and "not healthy" in x.out and A in x.out)
    check("but the stack's real state is still recorded (deployed-sha = what is running now)", r.deployed == B)
    r.done()
    for down_c in ("offerdesk-nginx", "offerdesk-waf", "offerdesk-oauth2-proxy"):
        r = Rig()
        x = r.run(B, script="deploy.sh", FAKE_DOWN_CONTAINER=down_c)
        check(f"if {down_c} is not running, deploy.sh fails loudly", x.rc == 1 and "not healthy" in x.out, x.out[-200:])
        r.done()
    for label, setup, args, kw, needle in (
            ("a bad SHA", None, ["notasha"], {}, "usage"),
            ("a commit that does not exist on GitHub", None, [B], {"FAKE_NO_COMMIT": "1"}, "not found on GitHub"),
    ):
        r = Rig()
        x = r.run(*args, script="deploy.sh", **kw)
        check(f"deploy.sh refuses {label}", x.rc == 1 and needle in x.out, x.out[-150:])
        r.done()
    r = Rig()
    (r.repo / ".env").unlink()
    x = r.run(B, script="deploy.sh")
    check("deploy.sh refuses without .env", x.rc == 1 and ".env is missing" in x.out)
    r.done()
    r = Rig()
    (r.repo / ".env").write_text("VAULT_APP_TOKEN=replace-me\n")
    x = r.run(B, script="deploy.sh")
    check("deploy.sh refuses while Vault is not set up (placeholder token)", x.rc == 1 and "Vault is not set up" in x.out)
    r.done()
    r = Rig(deployed=None)
    x = r.run(B, script="deploy.sh", FAKE_IMAGES=r.images(B))
    check("the first deployment (no previous version) works manually and installs the Python tools", x.rc == 0 and "first deployment" in x.out and "pip install" in r.log, x.out[-200:])
    r.done()


def section_safety() -> None:
    print("\n7. Safety properties across every scenario above")
    blob = "\n".join(ALL_CALLS)
    check("'docker compose down' was NEVER called by any script in any scenario", " down" not in blob.replace("docker compose", "").replace("--remove-orphans", ""))
    check("'-v' (delete volumes) was never passed to compose", " -v " not in blob and " -v\n" not in blob)
    r = Rig()
    x = r.run(FAKE_LATEST=B, FAKE_IMAGES=r.images(B), FAKE_BAD_SHAS=B, FAKE_MIGRATIONS="011_x.sql", FAKE_MIGRATE_ON=B)
    everything = x.out + r.notes
    check("no secret from .env appears in any alert or any output", SECRET_ROOT not in everything and SECRET_APP not in everything)
    check("the Vault token is passed to Vault through the environment, never as a command-line argument", SECRET_ROOT not in r.log)
    r.done()
    units = HERE / "deploy" / "systemd"
    svc = (units / "offerdesk-auto-deploy.service").read_text()
    tmr = (units / "offerdesk-auto-deploy.timer").read_text()
    check("the service runs as a normal user (placeholder replaced at install), not as root", "User=__DEPLOY_USER__" in svc and "auto-deploy.sh" in svc)
    check("it has a long timeout (a deploy can take minutes) and runs once at a time", "TimeoutStartSec=25min" in svc and "Type=oneshot" in svc)
    check("the timer fires 2 minutes after the previous run finished (never overlapping)", "OnUnitInactiveSec=2min" in tmr and "OnBootSec" in tmr)
    setup = (HERE / "deploy" / "server-setup.sh").read_text()
    check("server-setup.sh fills in that user and makes the backup folder writable by them",
          "__DEPLOY_USER__" in setup and "install -d -m 700 -o" in setup and "/var/backups/offerdesk" in setup)


def section_notify() -> None:
    print("\n8. scripts/notify_admin.py")
    sys.path.insert(0, str(HERE))
    from scripts import notify_admin as na
    tmp = Path(tempfile.mkdtemp(prefix="notify-"))
    old_root, old_load, old_send = na.ROOT, na.load_settings, na.send_email
    sent = []
    try:
        na.ROOT = tmp
        na.load_settings = lambda: SimpleNamespace(mail_mode="console")
        na.send_email = lambda s, **kw: sent.append(kw)
        (tmp / ".env").write_text("OTHER=1\n")
        check("without DEPLOY_ALERT_EMAIL it only logs and succeeds", na.main(["subj", "body"]) == 0 and not sent)
        (tmp / ".env").write_text("DEPLOY_ALERT_EMAIL=not-an-email\n")
        check("an invalid address is reported, nothing is sent", na.main(["subj", "body"]) == 1 and not sent)
        (tmp / ".env").write_text("DEPLOY_ALERT_EMAIL=Admin@Example.org\n")
        rc = na.main(["Deploy rolled back", "details here"])
        check("a valid address gets the email, subject prefixed, with the server name",
              rc == 0 and len(sent) == 1 and sent[0]["to"] == "admin@example.org" and sent[0]["subject"] == "[Offer Desk server] Deploy rolled back"
              and "details here" in sent[0]["body"] and "-- sent by " in sent[0]["body"])
        (tmp / ".env").write_text("DEPLOY_ALERT_EMAIL=a@example.org,b@example.org\n")
        sent.clear()
        na.main(["s", "b"])
        check("several addresses each get one", sorted(k["to"] for k in sent) == ["a@example.org", "b@example.org"])

        def boom(s, **kw):
            raise na.MailError("smtp down")
        na.send_email = boom
        check("a mail failure is reported as a non-zero exit, never an exception", na.main(["s", "b"]) == 1)
        check("wrong arguments print the usage", na.main([]) == 2)
    finally:
        na.ROOT, na.load_settings, na.send_email = old_root, old_load, old_send
        shutil.rmtree(tmp)


GITENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org",
              GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=GITENV).stdout.strip()


class RealRig(Rig):
    """The same bench, but with REAL git: a bare 'GitHub' repository on disk (its path ends in github.com/Nijjil-Narula/offer-desk.git so the
    owner is worked out exactly as on the server), a pusher that makes commits, and the server's clone. Only Docker is still a stand-in."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="rrig-"))
        self.origin = self.root / "github.com" / "Nijjil-Narula" / "offer-desk.git"
        self.origin.parent.mkdir(parents=True)
        seed = self.root / "seed"
        seed.mkdir()
        git("init", "-q", "-b", "main", cwd=seed)
        (seed / "deploy").mkdir()
        for f in ("deploy.sh", "auto-deploy.sh", "backup.sh"):
            shutil.copyfile(HERE / "deploy" / f, seed / "deploy" / f)
        for rel, body in (("requirements.txt", "flask==3.0\n"), ("docker-compose.yml", "# base\n"), ("docker-compose.prod.yml", "# prod\n"),
                          ("db/migrations/001_init.sql", "CREATE TABLE things (id int);\n"), ("nginx/nginx.conf", "# nginx\n"), ("vault/vault.hcl", "# vault\n"),
                          (".gitignore", ".env\n.venv/\n")):
            (seed / rel).parent.mkdir(parents=True, exist_ok=True)
            (seed / rel).write_text(body)
        git("add", "-A", cwd=seed)
        git("commit", "-qm", "A: first version", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.origin), cwd=self.root)
        self.pusher = self.root / "pusher"
        git("clone", "-q", str(self.origin), str(self.pusher), cwd=self.root)
        self.repo = self.root / "repo"
        git("clone", "-q", str(self.origin), str(self.repo), cwd=self.root)
        self.A = git("rev-parse", "HEAD", cwd=self.repo)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self._exe(self.bin / "docker", DOCKER)
        (self.repo / ".venv" / "bin").mkdir(parents=True)
        self._exe(self.repo / ".venv" / "bin" / "python", PYTHON)
        self._exe(self.repo / ".venv" / "bin" / "pip", PIP)
        (self.root / "show").mkdir()
        (self.repo / ".env").write_text(f"POSTGRES_USER=od\nPOSTGRES_DB=offerdesk\nVAULT_DEV_ROOT_TOKEN={SECRET_ROOT}\nVAULT_APP_TOKEN={SECRET_APP}\nDEPLOY_ALERT_EMAIL=admin@example.org\n")
        (self.repo / ".git" / "deployed-sha").write_text(self.A + "\n")
        self.calls, self.notes_file, self.backups = self.root / "calls.log", self.root / "notify.log", self.root / "backups"
        self.calls.write_text("")

    def push(self, files: dict, message: str, branch: str = "main") -> str:
        for rel, body in files.items():
            (self.pusher / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.pusher / rel).write_text(body)
        git("add", "-A", cwd=self.pusher)
        git("commit", "-qm", message, cwd=self.pusher)
        git("push", "-q", "origin", f"HEAD:{branch}", cwd=self.pusher)
        return git("rev-parse", "HEAD", cwd=self.pusher)

    def head(self) -> str:
        return git("rev-parse", "HEAD", cwd=self.repo)


def section_real_git() -> None:
    print("\n9. The same scripts with REAL git (a real repository, only Docker is a stand-in)")
    if not shutil.which("git"):
        print("  SKIP  git not available here")
        return
    r = RealRig()
    b = r.push({"db/migrations/002_add.sql": "ALTER TABLE things ADD COLUMN extra int;\n"}, "B: add a column")
    x = r.run(FAKE_IMAGES=r.images(b))
    check("real git: the newest commit on 'main' is found, checked out, and deployed", r.deployed == b and r.head() == b, x.out[-300:])
    check("real git: the new migration file is really in the server's folder", (r.repo / "db" / "migrations" / "002_add.sql").is_file())
    check("the image names use the owner from the real remote URL, lower-cased", f"ghcr.io/nijjil-narula/offer-desk/desk:{b}" in r.log and f"ghcr.io/nijjil-narula/offer-desk/portal:{b}" in r.log)
    r.done()

    r = RealRig()
    c = r.push({"db/migrations/003_drop.sql": "-- retire it\nDROP TABLE things;\n"}, "C: drop a table")
    x = r.run(FAKE_IMAGES=r.images(c))
    check("real git: a destructive migration is found with git diff and git show, and WAITS", r.deployed == r.A and "003_drop.sql" in r.notes and not up_calls(r), x.out[-300:])
    r.run("approve", c)
    r.run(FAKE_IMAGES=r.images(c))
    check("real git: after approval it deploys", r.deployed == c and r.head() == c)
    r.done()

    r = RealRig()
    safe = r.push({"db/migrations/002_add.sql": "CREATE TABLE more (id int);\n", "docs.md": "DELETE FROM mentioned_in_docs;\n"}, "D: safe migration, risky words in a doc")
    r.run(FAKE_IMAGES=r.images(safe))
    check("real git: only files under db/migrations are scanned (words in other files are ignored)", r.deployed == safe)
    r.done()

    r = RealRig()
    git("checkout", "-q", "-b", "side", cwd=r.pusher)                         # a commit that is NOT in main's history
    side = r.push({"side.txt": "x\n"}, "a commit on another branch", branch="side")
    git("checkout", "-q", "main", cwd=r.pusher)
    newest = r.push({"db/migrations/002_ok.sql": "CREATE TABLE ok (id int);\n"}, "main moves on without it")
    git("fetch", "-q", "origin", cwd=r.repo)
    check("(setup) the running commit really is not an ancestor of main", subprocess.run(["git", "merge-base", "--is-ancestor", side, newest], cwd=r.repo, env=GITENV).returncode == 1)
    (r.repo / ".git" / "deployed-sha").write_text(side + "\n")
    r.run(FAKE_IMAGES=r.images(newest))
    check("real git: 'main does not contain the running version' is detected by merge-base and REFUSED", "REFUSED" in r.notes and not up_calls(r) and r.deployed == side, r.notes[:200])
    r.done()

    r = RealRig()
    reqs = r.push({"requirements.txt": "flask==3.1\n"}, "E: bump a dependency")
    r.run(FAKE_IMAGES=r.images(reqs))
    check("real git: a changed requirements.txt triggers the Python tools refresh", "pip install" in r.log)
    r.done()
    r = RealRig()
    docs = r.push({"README.md": "hello\n"}, "F: docs only")
    r.run(FAKE_IMAGES=r.images(docs))
    check("real git: an unchanged requirements.txt does not", r.deployed == docs and "pip install" not in r.log)
    r.done()

    r = RealRig()
    v = r.push({"vault/vault.hcl": "# vault changed\n", "nginx/nginx.conf": "# nginx changed\n"}, "G: vault and nginx config")
    x = r.run(v, script="deploy.sh", FAKE_IMAGES=r.images(v), FAKE_NGINX="1")
    check("real git: a change under vault/ prints the restart note", "files under vault/ changed" in x.out, x.out[-300:])
    check("real git: nginx is tested and reloaded", "nginx -t" in r.log and "nginx -s reload" in r.log)
    check("real git: the previous version is kept in .git/previous-sha", (r.repo / ".git" / "previous-sha").read_text().strip() == r.A)
    r.done()

    r = RealRig()
    bad = r.push({"docker-compose.yml": "# base changed upstream\n"}, "H: changes a file someone edited by hand on the server")
    (r.repo / "docker-compose.yml").write_text("# edited by hand on the server\n")
    x = r.run(FAKE_IMAGES=r.images(bad))
    check("a hand-edited server file blocks the checkout: the deploy FAILS and the running version is kept", r.deployed == r.A and x.rc == 1, x.out[-300:])
    check("and you are emailed that it was rolled back", "ROLLED BACK" in r.notes)
    check("the hand edit is left untouched (nothing is overwritten)", (r.repo / "docker-compose.yml").read_text() == "# edited by hand on the server\n")
    r.done()


def main() -> int:
    if not shutil.which("bash") or not shutil.which("flock"):
        print("  SKIP  bash or flock not available here")
        return 0
    section_basics()
    section_success()
    section_failures()
    section_controls()
    section_deploy_sh()
    section_safety()
    section_notify()
    section_real_git()
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
