"""Manage who may use the staff dashboard. Just run it and answer the questions:

    .venv/bin/python -m scripts.staff_manager                  (Windows: .\\venv\\Scripts\\python.exe -m scripts.staff_manager)

It asks for the email, then whether the person is a TA or the approver. Without questions:

    -m scripts.staff_manager --list
    -m scripts.staff_manager --add new@example.org --role ta
    -m scripts.staff_manager --add new@example.org --role approver --replace
    -m scripts.staff_manager --remove old@example.org

Rules it enforces (the app refuses to start if any of them is broken):
  * many TAs, but only ONE approver by default. A new approver REPLACES the old one (--replace).
    --allow-multiple-approvers is the deliberate exception.
  * one account holds one role: nobody is both TA and approver (separation of duties)
  * there is always at least one TA and one approver
It keeps .env (STAFF_TA_EMAILS, STAFF_APPROVER_EMAILS) and oauth2-proxy/allowed-emails.txt in step, then restarts the staff
app and the login proxy, because they only read these lists when they start (--no-restart skips that)."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from core.staff import RoleConfigError, _parse
from scripts.vault_bootstrap import ROOT, read_env, set_env

TA_KEY, AP_KEY = "STAFF_TA_EMAILS", "STAFF_APPROVER_EMAILS"


class StaffError(Exception):
    """A change that is refused, with a plain-words reason."""


class State:
    def __init__(self, ta: set, ap: set, allowed: list):
        self.ta, self.ap, self.allowed = set(ta), set(ap), list(allowed)

    @property
    def orphans(self) -> set:
        """Addresses that may log in with Google but hold no role (usually a leftover)."""
        return {e for e in self.allowed if e not in self.ta | self.ap}


def one_email(value: str) -> str:
    try:
        found = _parse(value or "", "email")
    except RoleConfigError:
        raise StaffError("that is not a valid email address") from None
    if len(found) != 1:
        raise StaffError("give exactly one email address")
    return next(iter(found))


def load_state(root: Path) -> State:
    env = read_env(root / ".env")
    try:
        ta = set(_parse(env.get(TA_KEY, ""), TA_KEY))
        ap = set(_parse(env.get(AP_KEY, ""), AP_KEY))
    except RoleConfigError as exc:
        raise StaffError(f".env has a problem: {exc}") from None
    f = root / "oauth2-proxy" / "allowed-emails.txt"
    allowed = []
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                allowed.append(line)
    return State(ta, ap, allowed)


def check_invariants(ta: set, ap: set, allow_multiple_approvers: bool = False) -> None:
    if ta & ap:
        raise StaffError("one account cannot be both a TA and the approver")
    if not ta:
        raise StaffError("there must always be at least one TA: add the new TA first, then remove this one")
    if not ap:
        raise StaffError("there must always be an approver: add the new approver first (it replaces the old one)")
    if len(ap) > 1 and not allow_multiple_approvers:
        raise StaffError("only one approver is allowed by default")


def plan_add(st: State, email: str, role: str, *, replace=False, allow_multi=False, move=False) -> tuple[set, set, set, list]:
    """Returns (new TAs, new approvers, addresses to drop from the login list, notes). Raises StaffError."""
    ta, ap, drop, notes = set(st.ta), set(st.ap), set(), []
    if role == "ta":
        if email in ta:
            raise StaffError(f"{email} is already a TA: nothing to change")
        if email in ap:
            if not move:
                raise StaffError(f"{email} is the approver. One account holds one role. Moving them to TA needs --yes, "
                                 "and the approver seat must then be filled by someone else first.")
            ap.discard(email)
            notes.append(f"{email} moves from approver to TA")
        ta.add(email)
    else:
        if email in ap:
            raise StaffError(f"{email} is already the approver: nothing to change")
        if email in ta:
            if not move:
                raise StaffError(f"{email} is a TA. One account holds one role. Making them approver needs --yes.")
            ta.discard(email)
            notes.append(f"{email} moves from TA to approver")
        if ap and not allow_multi:
            if not replace:
                raise StaffError(f"there is already an approver ({', '.join(sorted(ap))}). "
                                 "Only one is allowed by default: use --replace to swap them.")
            drop |= ap
            notes.append(f"the previous approver ({', '.join(sorted(ap))}) is removed and loses access")
            ap = set()
        ap.add(email)
    check_invariants(ta, ap, allow_multi)
    return ta, ap, drop, notes


def plan_remove(st: State, email: str) -> tuple[set, set, set, list]:
    ta, ap = set(st.ta), set(st.ap)
    if email in ta:
        ta.discard(email)
        what = "TA"
    elif email in ap:
        ap.discard(email)
        what = "approver"
    elif email in st.allowed:
        return ta, ap, {email}, [f"{email} had no role; removed from the login list"]
    else:
        raise StaffError(f"{email} is not in any list")
    check_invariants(ta, ap, allow_multiple_approvers=True)
    return ta, ap, {email}, [f"{email} is removed as {what} and can no longer log in"]


def _backup_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def apply_changes(root: Path, ta: set, ap: set, drop: set, old: State) -> None:
    env = root / ".env"
    if env.is_file():
        shutil.copyfile(env, env.with_name(f".env.before-staff-change-{_backup_stamp()}"))
    set_env(env, {TA_KEY: ",".join(sorted(ta)), AP_KEY: ",".join(sorted(ap))})
    f = root / "oauth2-proxy" / "allowed-emails.txt"
    f.parent.mkdir(parents=True, exist_ok=True)
    if f.is_file():
        shutil.copyfile(f, f.with_name(f.name + ".bak"))      # one rolling backup (*.bak is ignored by Git)
    keep_orphans = {e for e in old.orphans if e not in drop}
    # Written IN PLACE (same file) so a running container that mounts it sees the new content straight away.
    f.write_text("\n".join(sorted(ta | ap | keep_orphans)) + "\n", encoding="utf-8")


def github_owner(root: Path) -> str:
    out = subprocess.run(["git", "remote", "get-url", "origin"], cwd=root, capture_output=True, text=True).stdout.strip()
    m = re.search(r"github\.com[:/]([^/]+)/", out)
    return m.group(1).lower() if m else ""


def compose_command(root: Path) -> tuple[list[str], dict]:
    """On the server (a deployed commit is recorded) use the production override; on a laptop use the plain compose file."""
    env = dict(os.environ)
    cmd = ["docker", "compose"]
    sha_file, prod = root / ".git" / "deployed-sha", root / "docker-compose.prod.yml"
    if sha_file.is_file() and prod.is_file():
        env["GHCR_OWNER"] = github_owner(root)
        env["IMAGE_TAG"] = sha_file.read_text().strip()
        cmd += ["-f", "docker-compose.yml", "-f", "docker-compose.prod.yml"]
    return cmd + ["up", "-d", "--force-recreate", "app", "oauth2-proxy"], env


def restart(root: Path, say=print) -> bool:
    cmd, env = compose_command(root)
    say("Restarting the staff app and the login proxy (staff see a few seconds of downtime; candidates are not affected)...")
    try:
        r = subprocess.run(cmd, cwd=root, env=env)
    except OSError:
        r = None
    if r is None or r.returncode != 0:
        say("Could not restart automatically. Run this yourself:\n  " + " ".join(cmd))
        return False
    say("Restarted.")
    return True


def record_audit(root: Path, change: str, role: str, email: str, say=print) -> None:
    """Best effort: the audit log gets WHAT changed and a short fingerprint of the address, never the address itself."""
    try:
        from core import audit
        from core.config import load_settings
        from core.db import connect_app
        conn = connect_app(load_settings(root / ".env"))
        audit.record(conn, actor=f"admin:{getpass.getuser()}", action="staff_roles_changed", ip="local",
                     detail={"change": change, "role": role, "email_sha256_10": hashlib.sha256(email.encode()).hexdigest()[:10]})
        conn.close()
    except Exception:                                          # noqa: BLE001  (an unreachable database must not block the change)
        say("Note: could not write the audit entry (database not reachable from here). The change itself was made.")


def make_confirm(auto_yes: bool = False, ask=input):
    def confirm(question: str, default: bool) -> bool:
        if auto_yes:
            return True
        answer = ask(f"{question} [{'Y/n' if default else 'y/N'}] ").strip().lower()
        return default if not answer else answer.startswith("y")
    return confirm


def show(st: State, say=print) -> None:
    say(f"\nTAs ({len(st.ta)}): " + (", ".join(sorted(st.ta)) or "none"))
    say(f"Approver ({len(st.ap)}): " + (", ".join(sorted(st.ap)) or "none"))
    if st.orphans:
        say("Warning: these addresses can log in with Google but hold no role: " + ", ".join(sorted(st.orphans)))


def finish(root: Path, st: State, ta, ap, drop, notes, change, role, email, *, no_restart, say, confirm) -> int:
    for n in notes:
        say("  - " + n)
    if not confirm("Apply this change?", default=False):
        say("Cancelled. Nothing was changed.")
        return 1
    apply_changes(root, ta, ap, drop, st)
    record_audit(root, change, role, email, say)
    say("Saved .env and oauth2-proxy/allowed-emails.txt (a backup of each was kept).")
    if no_restart:
        say("NOT restarted: the change takes effect only after:  docker compose up -d --force-recreate app oauth2-proxy")
    elif confirm("Restart the staff app and login proxy now so it takes effect?", default=True):
        restart(root, say)
    else:
        say("Not restarted yet. The change takes effect after:  docker compose up -d --force-recreate app oauth2-proxy")
    return 0


def interactive(root: Path, *, ask=input, say=print, no_restart=False) -> int:
    confirm = make_confirm(False, ask)
    say("=== Offer Desk: staff accounts ===")
    while True:
        st = load_state(root)
        show(st, say)
        choice = ask("\n1) Add someone   2) Remove someone   3) Quit\nChoose 1, 2 or 3: ").strip()
        try:
            if choice == "1":
                email = one_email(ask("Email address: "))
                r = ask("Is this person a TA or the approver?  [t] TA   [a] approver: ").strip().lower()
                if r not in ("t", "a", "ta", "approver"):
                    raise StaffError("answer t or a")
                role = "ta" if r.startswith("t") else "approver"
                try:
                    ta, ap, drop, notes = plan_add(st, email, role)
                except StaffError as first:
                    msg = str(first)
                    if "use --replace" in msg and confirm(msg.replace("use --replace to swap them.", "Replace them?"), False):
                        ta, ap, drop, notes = plan_add(st, email, role, replace=True)
                    elif "needs --yes" in msg and confirm(f"{email} already holds the other role. Move them?", False):
                        ta, ap, drop, notes = plan_add(st, email, role, move=True)
                    else:
                        raise
                notes.insert(0, f"{email} will be added as {'TA' if role == 'ta' else 'the approver'}")
                finish(root, st, ta, ap, drop, notes, "add", role, email, no_restart=no_restart, say=say, confirm=confirm)
            elif choice == "2":
                email = one_email(ask("Email address to remove: "))
                ta, ap, drop, notes = plan_remove(st, email)
                finish(root, st, ta, ap, drop, notes, "remove", "any", email, no_restart=no_restart, say=say, confirm=confirm)
            elif choice == "3":
                return 0
            else:
                say("Please type 1, 2 or 3.")
        except StaffError as exc:
            say(f"\nNot done: {exc}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="show who has access")
    ap.add_argument("--add", metavar="EMAIL")
    ap.add_argument("--role", choices=["ta", "approver"], help="with --add")
    ap.add_argument("--remove", metavar="EMAIL")
    ap.add_argument("--replace", action="store_true", help="with --add --role approver: replace the current approver")
    ap.add_argument("--allow-multiple-approvers", action="store_true", help="the exception: allow a second approver")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation; also allows moving someone between roles")
    ap.add_argument("--no-restart", action="store_true", help="change the files but do not restart the app")
    ap.add_argument("--root", default=str(ROOT), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.root)
    try:
        if a.list:
            show(load_state(root))
            return 0
        if a.add is not None or a.remove is not None:
            st = load_state(root)
            if a.add is not None:
                if not a.role:
                    raise StaffError("add --role ta or --role approver")
                email = one_email(a.add)
                ta, ap_, drop, notes = plan_add(st, email, a.role, replace=a.replace, allow_multi=a.allow_multiple_approvers, move=a.yes)
                notes.insert(0, f"{email} will be added as {'TA' if a.role == 'ta' else 'the approver'}")
                change, role = "add", a.role
            else:
                email = one_email(a.remove)
                ta, ap_, drop, notes = plan_remove(st, email)
                change, role = "remove", "any"
            return finish(root, st, ta, ap_, drop, notes, change, role, email, no_restart=a.no_restart, say=print,
                          confirm=make_confirm(a.yes))
        return interactive(root, no_restart=a.no_restart)
    except StaffError as exc:
        print(f"Not done: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
