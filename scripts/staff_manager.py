"""Manage who may use the staff dashboard. Just run it and answer the questions:

    .venv/bin/python -m scripts.staff_manager                  (Windows: .\\venv\\Scripts\\python.exe -m scripts.staff_manager)

It asks for the email, then whether the person is a TA or the approver. To remove, it asks which kind of person and shows a
numbered list. Removing the only approver (or only TA) asks who takes over, in the same step. Anyone who can log in but holds
no role MUST be dealt with first (make them TA/approver, or remove their access) before anything else. Without questions:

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


def reload_nginx(say=print) -> bool:
    """Belt and braces: ask nginx to look its upstream addresses up again (a recreated container gets a new address; without
    this the staff door could answer 502 until nginx is reloaded). The nginx config also re-resolves by itself every few seconds."""
    cmd = ["docker", "exec", "offerdesk-nginx", "nginx", "-s", "reload"]
    try:
        r = subprocess.run(cmd, capture_output=True)
    except OSError:
        r = None
    if r is None or r.returncode != 0:
        say("Could not reload nginx. If staff see '502 Bad Gateway', run:  " + " ".join(cmd))
        return False
    return True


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
    reload_nginx(say)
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


def finish(root: Path, st: State, ta, ap, drop, notes, change, role, email, *, no_restart, say, confirm, restart_prompt=True) -> int:
    for n in notes:
        say("  - " + n)
    if not confirm("Apply this change?", default=False):
        say("Cancelled. Nothing was changed.")
        return 1
    apply_changes(root, ta, ap, drop, st)
    record_audit(root, change, role, email, say)
    say("Saved .env and oauth2-proxy/allowed-emails.txt (a backup of each was kept).")
    if not restart_prompt:
        return 0                                   # the caller restarts once, after several changes
    if no_restart:
        say("NOT restarted: the change takes effect only after:  docker compose up -d --force-recreate app oauth2-proxy")
    elif confirm("Restart the staff app and login proxy now so it takes effect?", default=True):
        restart(root, say)
    else:
        say("Not restarted yet. The change takes effect after:  docker compose up -d --force-recreate app oauth2-proxy")
    return 0


def add_with_prompts(st: State, email: str, role: str, confirm) -> tuple[set, set, set, list]:
    """plan_add, but where the CLI would need --replace or --yes the person is asked instead."""
    try:
        return plan_add(st, email, role)
    except StaffError as first:
        msg = str(first)
        if "use --replace" in msg and confirm(msg.replace("use --replace to swap them.", "Replace them?"), False):
            return plan_add(st, email, role, replace=True)
        if "needs --yes" in msg and confirm(f"{email} already holds the other role. Move them?", False):
            return plan_add(st, email, role, move=True)
        raise


def pick_person(ask, say, people, what: str):
    """Numbered list; the answer is a number or the address itself. None means cancelled."""
    people = sorted(people)
    if not people:
        raise StaffError(f"there is nobody to remove under '{what}'")
    say(f"\n{what}:")
    for i, p in enumerate(people, 1):
        say(f"  {i}) {p}")
    while True:
        a = ask("Type the number (or c to cancel): ").strip().lower()
        if a in ("", "c", "q"):
            return None
        if a.isdigit() and 1 <= int(a) <= len(people):
            return people[int(a) - 1]
        if a in people:
            return a
        say("Please type one of the numbers shown, or c to cancel.")


def plan_remove_with_replacement(st: State, email: str, ask, say, confirm):
    """Remove someone. If that would leave no TA or no approver, ask who takes over, in the same step. None = cancelled."""
    try:
        return plan_remove(st, email)
    except StaffError:
        role = "approver" if email in st.ap else "ta"
        label = "approver" if role == "approver" else "TA"
        say(f"\n{email} is the only {label}, and there must always be one. Say who takes over, and it is done in one step.")
        new = ask(f"Email of the new {label} (or c to cancel): ").strip()
        if new.lower() in ("", "c", "q"):
            return None
        new = one_email(new)
        if new == email:
            raise StaffError("that is the same person")
        if role == "approver":
            try:
                ta2, ap2, drop2, notes2 = plan_add(st, new, role, replace=True)
            except StaffError as exc:
                if "needs --yes" in str(exc) and confirm(f"{new} is a TA now. Move them to approver?", False):
                    ta2, ap2, drop2, notes2 = plan_add(st, new, role, replace=True, move=True)
                else:
                    raise
        else:
            ta2, ap2, drop2, notes2 = add_with_prompts(st, new, role, confirm)
        notes2.insert(0, f"{new} will be added as {label}")
        if role == "approver":
            return ta2, ap2, drop2 | {email}, notes2 + [f"{email} is removed as approver and can no longer log in"]
        ta3, ap3, drop3, notes3 = plan_remove(State(ta2, ap2, st.allowed + [new]), email)
        return ta3, ap3, drop2 | drop3, notes2 + notes3


def resolve_leftovers(root: Path, *, ask, say, confirm, no_restart) -> bool:
    """Everyone on the login list must hold a role. Decide about each leftover now. False = the person chose to quit."""
    changed = False
    while True:
        st = load_state(root)
        if not st.orphans:
            break
        email = sorted(st.orphans)[0]
        say(f"\n{email} can log in with Google but has NO role here. Decide now, before anything else:")
        c = ask("  [t] make them a TA   [a] make them the approver   [r] remove their access   [q] quit\n  Choose: ").strip().lower()
        if c in ("q", "quit"):
            if changed and not no_restart and confirm("Restart now so the changes made so far take effect?", True):
                restart(root, say)
            return False
        try:
            if c in ("t", "a"):
                role = "ta" if c == "t" else "approver"
                ta, ap, drop, notes = add_with_prompts(st, email, role, confirm)
                notes.insert(0, f"{email} will be added as {'TA' if role == 'ta' else 'the approver'}")
                done = finish(root, st, ta, ap, drop, notes, "add", role, email, no_restart=True, say=say, confirm=confirm, restart_prompt=False)
            elif c == "r":
                ta, ap, drop, notes = plan_remove(st, email)
                done = finish(root, st, ta, ap, drop, notes, "remove", "any", email, no_restart=True, say=say, confirm=confirm, restart_prompt=False)
            else:
                say("Please type t, a, r or q.")
                continue
            changed = changed or done == 0
        except StaffError as exc:
            say(f"\nNot done: {exc}")
    if changed:
        if no_restart:
            say("NOT restarted: the changes take effect only after:  docker compose up -d --force-recreate app oauth2-proxy")
        elif confirm("Restart the staff app and login proxy now so the changes take effect?", True):
            restart(root, say)
    return True


def interactive(root: Path, *, ask=input, say=print, no_restart=False) -> int:
    confirm = make_confirm(False, ask)
    say("=== Offer Desk: staff accounts ===")
    while True:
        if not resolve_leftovers(root, ask=ask, say=say, confirm=confirm, no_restart=no_restart):
            return 0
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
                ta, ap, drop, notes = add_with_prompts(st, email, role, confirm)
                notes.insert(0, f"{email} will be added as {'TA' if role == 'ta' else 'the approver'}")
                finish(root, st, ta, ap, drop, notes, "add", role, email, no_restart=no_restart, say=say, confirm=confirm)
            elif choice == "2":
                k = ask("Remove which kind of person?   [t] a TA   [a] the approver   [c] cancel\nChoose: ").strip().lower()
                if k in ("t", "ta"):
                    email, role = pick_person(ask, say, st.ta, "TAs"), "ta"
                elif k in ("a", "approver"):
                    email, role = pick_person(ask, say, st.ap, "Approver"), "approver"
                else:
                    say("Cancelled." if k in ("c", "q", "") else "Please type t, a or c.")
                    continue
                if email is None:
                    say("Cancelled.")
                    continue
                plan = plan_remove_with_replacement(st, email, ask, say, confirm)
                if plan is None:
                    say("Cancelled.")
                    continue
                ta, ap, drop, notes = plan
                finish(root, st, ta, ap, drop, notes, "remove", role, email, no_restart=no_restart, say=say, confirm=confirm)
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
