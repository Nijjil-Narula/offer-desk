"""Self-check for the two admin tools: scripts/staff_manager.py and scripts/cert_manager.py.
Needs openssl. The database is used only to prove the audit entry (skipped, not failed, when it is not reachable).
Run:  python admin_tools_check.py"""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.staff import RoleConfigError, roles_from_settings        # noqa: E402
from scripts import staff_manager as sm                             # noqa: E402
from scripts.vault_bootstrap import ROOT, read_env, set_env         # noqa: E402

PASSED = FAILED = SKIPPED = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


def skip(name: str, why: str) -> None:
    global SKIPPED
    SKIPPED += 1
    print(f"  SKIP  {name} ({why})")


def run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = sm.main(argv)
    return code, buf.getvalue()


def make_root(ta=("ta1@example.org", "ta2@example.org"), ap=("boss@example.org",), extra_allowed=(), real_env=False) -> Path:
    root = Path(tempfile.mkdtemp(prefix="staffroot-"))
    (root / "oauth2-proxy").mkdir()
    if real_env and (ROOT / ".env").is_file():
        shutil.copyfile(ROOT / ".env", root / ".env")
        set_env(root / ".env", {"STAFF_TA_EMAILS": ",".join(ta), "STAFF_APPROVER_EMAILS": ",".join(ap)})
    else:
        (root / ".env").write_text(f"POSTGRES_USER=x\nSECRET_KEEP=do-not-touch\nSTAFF_TA_EMAILS={','.join(ta)}\n"
                                   f"STAFF_APPROVER_EMAILS={','.join(ap)}\nTRAILER=last-line\n", encoding="utf-8")
    (root / "oauth2-proxy" / "allowed-emails.txt").write_text("\n".join([*ap, *ta, *extra_allowed]) + "\n", encoding="utf-8")
    return root


def state(root: Path):
    st = sm.load_state(root)
    return st.ta, st.ap, set(st.allowed)


def app_would_start(root: Path) -> bool:
    env = read_env(root / ".env")
    try:
        roles_from_settings(SimpleNamespace(staff_ta_emails=env.get("STAFF_TA_EMAILS", ""),
                                            staff_approver_emails=env.get("STAFF_APPROVER_EMAILS", "")))
        return True
    except RoleConfigError:
        return False


def staff_section() -> None:
    print("\n1. Staff manager: adding a TA")
    r = make_root()
    code, out = run(["--root", str(r), "--add", "  New.Person@Example.ORG ", "--role", "ta", "--yes", "--no-restart"])
    ta, ap, allowed = state(r)
    check("a TA is added (any capitals and spaces are cleaned up)", code == 0 and "new.person@example.org" in ta, out)
    check("the new TA may also log in (login list in step with the roles)", "new.person@example.org" in allowed)
    check("the approver is untouched", ap == {"boss@example.org"})
    check("the app would start with the result", app_would_start(r))
    env_text = (r / ".env").read_text()
    check("every other line of .env is kept exactly (secrets, order, last line)",
          "SECRET_KEEP=do-not-touch" in env_text and env_text.rstrip().endswith("TRAILER=last-line") and "POSTGRES_USER=x" in env_text)
    check("a backup of .env and of the login list was kept",
          any(p.name.startswith(".env.before-staff-change-") for p in r.iterdir()) and (r / "oauth2-proxy" / "allowed-emails.txt.bak").is_file())
    code, out = run(["--root", str(r), "--add", "new.person@example.org", "--role", "ta", "--yes", "--no-restart"])
    check("adding the same TA again is refused and changes nothing", code == 1 and "already a TA" in out)
    check("many TAs are allowed", all(run(["--root", str(r), "--add", f"extra{i}@example.org", "--role", "ta", "--yes", "--no-restart"])[0] == 0 for i in range(5))
          and len(state(r)[0]) == 8)
    for bad in ("not-an-email", "a@b", "two@example.org three@example.org", ""):
        code, out = run(["--root", str(r), "--add", bad, "--role", "ta", "--yes", "--no-restart"])
        check(f"invalid input is refused: {bad!r}", code == 1 and "Not done" in out)
    shutil.rmtree(r)

    print("\n2. Staff manager: the approver (only ONE by default)")
    r = make_root()
    code, out = run(["--root", str(r), "--add", "newboss@example.org", "--role", "approver", "--yes", "--no-restart"])
    check("a second approver is REFUSED by default and nothing changes",
          code == 1 and "there is already an approver" in out and state(r)[1] == {"boss@example.org"} and "newboss@example.org" not in state(r)[2], out)
    code, out = run(["--root", str(r), "--add", "newboss@example.org", "--role", "approver", "--replace", "--yes", "--no-restart"])
    ta, ap, allowed = state(r)
    check("--replace swaps the approver", code == 0 and ap == {"newboss@example.org"}, out)
    check("the OLD approver loses access completely (removed from the login list too)", "boss@example.org" not in allowed and "boss@example.org" not in ta)
    check("the app would start after a replacement", app_would_start(r))
    code, out = run(["--root", str(r), "--add", "second@example.org", "--role", "approver", "--allow-multiple-approvers", "--yes", "--no-restart"])
    check("a second approver is possible only with the explicit exception flag", code == 0 and len(state(r)[1]) == 2)
    shutil.rmtree(r)

    print("\n3. Staff manager: one account, one role; never without a TA or approver")
    r = make_root()
    code, out = run(["--root", str(r), "--add", "ta1@example.org", "--role", "approver", "--replace", "--no-restart"])
    check("a TA cannot be made approver without an explicit --yes (and nothing changes)",
          code == 1 and "needs --yes" in out and "ta1@example.org" in state(r)[0] and state(r)[1] == {"boss@example.org"}, out)
    code, out = run(["--root", str(r), "--add", "boss@example.org", "--role", "ta", "--yes", "--no-restart"])
    check("moving the ONLY approver to TA is refused: it would leave no approver",
          code == 1 and "always be an approver" in out and state(r)[1] == {"boss@example.org"}, out)
    code, out = run(["--root", str(r), "--remove", "boss@example.org", "--yes", "--no-restart"])
    check("removing the only approver is refused", code == 1 and "always be an approver" in out and state(r)[1] == {"boss@example.org"}, out)
    code, out = run(["--root", str(r), "--add", "ta1@example.org", "--role", "approver", "--replace", "--yes", "--no-restart"])
    ta, ap, allowed = state(r)
    check("a TA CAN become the approver with --yes --replace: the old approver goes, the other TA stays, the app would start",
          code == 0 and ap == {"ta1@example.org"} and ta == {"ta2@example.org"} and "boss@example.org" not in allowed and app_would_start(r), out)
    code, out = run(["--root", str(r), "--remove", "ta2@example.org", "--yes", "--no-restart"])
    check("removing the LAST TA is refused", code == 1 and "at least one TA" in out and state(r)[0] == {"ta2@example.org"}, out)
    shutil.rmtree(r)
    r = make_root()
    code, out = run(["--root", str(r), "--remove", "ta2@example.org", "--yes", "--no-restart"])
    ta, ap, allowed = state(r)
    check("a TA is removed when others remain, and loses access completely", code == 0 and "ta2@example.org" not in ta | allowed and app_would_start(r), out)
    code, out = run(["--root", str(r), "--remove", "nobody@example.org", "--yes", "--no-restart"])
    check("removing someone who is not listed is refused", code == 1 and "not in any list" in out)
    shutil.rmtree(r)

    print("\n4. Staff manager: leftovers in the login list")
    r = make_root(extra_allowed=("old.contractor@example.org",))
    code, out = run(["--list", "--root", str(r)])
    check("an address that can log in but has no role is reported", "old.contractor@example.org" in out and "no role" in out, out)
    run(["--root", str(r), "--add", "n@example.org", "--role", "ta", "--yes", "--no-restart"])
    check("it is KEPT (never deleted silently) when someone else is added", "old.contractor@example.org" in state(r)[2])
    code, out = run(["--root", str(r), "--remove", "old.contractor@example.org", "--yes", "--no-restart"])
    check("and can be removed on purpose", code == 0 and "old.contractor@example.org" not in state(r)[2])
    shutil.rmtree(r)

    print("\n5. Staff manager: the questions (interactive mode)")
    r = make_root()
    answers = iter(["1", "Fresh.TA@Example.org", "t", "y", "n", "3"])       # add > email > TA > apply > do not restart > quit
    shown = io.StringIO()
    with contextlib.redirect_stdout(shown):
        code = sm.interactive(r, ask=lambda prompt: (print(prompt, end=""), next(answers))[1])
    out = shown.getvalue()
    check("it asks for the email, then TA or approver, then confirms", "Email address:" in out and "TA or the approver" in out and "Apply this change?" in out)
    check("the TA was added", "fresh.ta@example.org" in state(r)[0] and code == 0)
    answers = iter(["1", "NewBoss@example.org", "a", "y", "y", "n", "3"])  # approver exists > asked to replace > yes > apply > no restart
    shown = io.StringIO()
    with contextlib.redirect_stdout(shown):
        sm.interactive(r, ask=lambda prompt: (print(prompt, end=""), next(answers))[1])
    out = shown.getvalue()
    check("adding a second approver makes it ask 'Replace them?'", "Replace them?" in out)
    check("answering yes replaces the approver", state(r)[1] == {"newboss@example.org"} and "boss@example.org" not in state(r)[2])
    answers = iter(["1", "x@example.org", "t", "n", "3"])                   # decline to apply
    before = (r / ".env").read_text()
    with contextlib.redirect_stdout(io.StringIO()):
        sm.interactive(r, ask=lambda prompt: next(answers))
    check("saying no at 'Apply this change?' changes nothing", (r / ".env").read_text() == before and "x@example.org" not in state(r)[2])
    shutil.rmtree(r)

    print("\n5b. Staff manager: removing people from a menu, and leftovers that must be settled first")
    def talk(root, replies):
        it, buf = iter(replies), io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = sm.interactive(root, ask=lambda prompt: (print(prompt, end=""), next(it))[1])
        return code, buf.getvalue()

    r = make_root()
    code, out = talk(r, ["2", "t", "1", "y", "n", "3"])                      # remove > a TA > number 1 > apply > no restart > quit
    check("remove asks which kind of person, then shows a numbered list", "Remove which kind of person?" in out and "  1) ta1@example.org" in out and "  2) ta2@example.org" in out, out)
    check("the chosen TA loses access completely (roles and login list)", "ta1@example.org" not in state(r)[0] | state(r)[2] and "ta2@example.org" in state(r)[0])
    code, out = talk(r, ["2", "a", "1", "c", "3"])                           # remove the approver, then cancel at 'who takes over'
    check("removing the only approver asks who takes over", "only approver" in out and "Email of the new approver" in out, out)
    check("cancelling there changes nothing", state(r)[1] == {"boss@example.org"})
    code, out = talk(r, ["2", "a", "1", "NewBoss@example.org", "y", "n", "3"])
    check("naming the successor does it in one step: new approver in, old approver out",
          state(r)[1] == {"newboss@example.org"} and "boss@example.org" not in state(r)[2] and app_would_start(r), out)
    shutil.rmtree(r)

    r = make_root(ta=("only.ta@example.org",))
    code, out = talk(r, ["2", "t", "1", "n", "3"])
    check("a TA who is the last one: refused to leave it empty and asks who takes over", "only TA" in out and "Email of the new TA" in out, out)
    code, out = talk(r, ["2", "t", "1", "Next.TA@example.org", "y", "n", "3"])
    check("the successor TA is added and the old one removed together", state(r)[0] == {"next.ta@example.org"} and "only.ta@example.org" not in state(r)[2] and app_would_start(r), out)
    shutil.rmtree(r)

    r = make_root(extra_allowed=("left.over@example.org",))
    code, out = talk(r, ["q"])
    check("a leftover (login but no role) is raised first and the menu is not reached until it is settled", "left.over@example.org" in out and "NO role" in out and "Add someone" not in out, out)
    code, out = talk(r, ["t", "y", "n", "3"])                                # make them a TA > apply > no restart > then the menu > quit
    check("it can be given a role (TA)", "left.over@example.org" in state(r)[0] and "Add someone" in out, out)
    shutil.rmtree(r)
    r = make_root(extra_allowed=("left.over@example.org",))
    code, out = talk(r, ["r", "y", "n", "3"])
    check("or its access can be removed (also from the login list)", "left.over@example.org" not in state(r)[0] | state(r)[1] | state(r)[2], out)
    shutil.rmtree(r)
    r = make_root(extra_allowed=("a.left@example.org", "b.left@example.org"))
    code, out = talk(r, ["t", "y", "r", "y", "n", "3"])                      # two leftovers: one becomes TA, one removed, ONE restart question
    check("several leftovers are settled one after another with a single restart question", out.count("Restart") == 1 and "a.left@example.org" in state(r)[0] and "b.left@example.org" not in state(r)[2], out)
    shutil.rmtree(r)

    print("\n6. Staff manager: restarting the right containers")
    binfile = Path(tempfile.mkdtemp(prefix="stubbin-"))
    log = binfile / "calls.log"
    (binfile / "docker").write_text(f'#!/usr/bin/env bash\necho "docker $* | GHCR_OWNER=${{GHCR_OWNER:-unset}} IMAGE_TAG=${{IMAGE_TAG:-unset}}" >> {log}\ncase "$*" in *"nginx -s reload"*) [ "${{FAKE_RELOAD_FAIL:-}}" = 1 ] && exit 1;; esac\nexit 0\n')
    (binfile / "docker").chmod((binfile / "docker").stat().st_mode | stat.S_IXUSR)
    old_path = os.environ["PATH"]
    os.environ["PATH"] = f"{binfile}:{old_path}"
    try:
        r = make_root()
        with contextlib.redirect_stdout(io.StringIO()):
            sm.restart(r)
        laptop = log.read_text()
        check("on a laptop: only the plain compose file, and only app + oauth2-proxy are recreated",
              "compose up -d --force-recreate app oauth2-proxy" in laptop and "docker-compose.prod.yml" not in laptop, laptop)
        check("after the restart, nginx is asked to reload (a recreated container has a new address)", "exec offerdesk-nginx nginx -s reload" in laptop, laptop)
        log.write_text("")
        os.environ["FAKE_RELOAD_FAIL"] = "1"
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown):
            sm.restart(r)
        del os.environ["FAKE_RELOAD_FAIL"]
        check("if the reload fails, the tool prints the command to run by hand", "502 Bad Gateway" in shown.getvalue() and "nginx -s reload" in shown.getvalue(), shown.getvalue())
        log.write_text("")
        (r / ".git").mkdir()
        (r / ".git" / "deployed-sha").write_text("0123456789abcdef0123456789abcdef01234567\n")
        (r / "docker-compose.prod.yml").write_text("services: {}\n")
        with contextlib.redirect_stdout(io.StringIO()):
            sm.restart(r)
        server = log.read_text()
        check("on the server: the production override and the deployed commit are used",
              "-f docker-compose.yml -f docker-compose.prod.yml up -d --force-recreate app oauth2-proxy" in server
              and "IMAGE_TAG=0123456789abcdef0123456789abcdef01234567" in server, server)
        log.write_text("")
        run(["--root", str(r), "--add", "n2@example.org", "--role", "ta", "--yes"])
        check("an add with --yes restarts automatically", "force-recreate app oauth2-proxy" in log.read_text())
        log.write_text("")
        run(["--root", str(r), "--add", "n3@example.org", "--role", "ta", "--yes", "--no-restart"])
        check("--no-restart never touches Docker", not log.exists() or log.read_text() == "")
        shutil.rmtree(r)
    finally:
        os.environ["PATH"] = old_path
        shutil.rmtree(binfile)

    print("\n6b. nginx staff door: the address of the login proxy is looked up again, not once at start-up")
    # the 'set $staff_upstream' line lives in the file scripts.staff_access generates (included by staff-common.conf), so read both
    snippet = (ROOT / "nginx" / "snippets" / "staff-common.conf").read_text(encoding="utf-8") + "\n" + (ROOT / "nginx" / "snippets" / "staff-access.conf").read_text(encoding="utf-8")
    live_lines = [l.strip() for l in snippet.splitlines() if not l.strip().startswith("#")]
    check("the snippet has Docker's resolver with a short validity", any(l.startswith("resolver 127.0.0.11") and "valid=" in l for l in live_lines))
    check("the upstream is held in a variable", any(l.startswith("set $staff_upstream ") for l in live_lines))
    check("proxy_pass uses the variable, not a fixed host name", "proxy_pass http://$staff_upstream;" in live_lines
          and not any(l.startswith("proxy_pass http://oauth2-proxy") or l.startswith("proxy_pass http://app") for l in live_lines))

    print("\n7. Staff manager: the audit log")
    if not (ROOT / ".env").is_file():
        skip("the audit entry", "no .env here")
    else:
        try:
            from core.config import load_settings
            from core.db import connect_app
            conn = connect_app(load_settings(ROOT / ".env"))
            conn.close()
            reachable = True
        except Exception:                                                   # noqa: BLE001
            reachable = False
        if not reachable:
            skip("the audit entry", "database not reachable")
        else:
            r = make_root(real_env=True)
            conn = connect_app(load_settings(ROOT / ".env"))
            with conn.cursor() as cur:
                cur.execute("SELECT coalesce(max(id), 0) FROM audit_log")
                last = cur.fetchone()[0]
            conn.rollback()
            run(["--root", str(r), "--add", "audited.person@example.org", "--role", "ta", "--yes", "--no-restart"])
            with conn.cursor() as cur:
                cur.execute("SELECT actor, detail FROM audit_log WHERE action = 'staff_roles_changed' AND id > %s", (last,))
                rows = cur.fetchall()
            conn.rollback()
            check("one audit entry is written for the change", len(rows) == 1, str(rows))
            check("it names the admin and the change, but NOT the person's email address",
                  bool(rows) and rows[0][0].startswith("admin:") and "audited.person" not in rows[0][1] and "email_sha256_10" in rows[0][1])
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM audit_log WHERE action = 'staff_roles_changed'")
            conn.rollback()
            conn.close()
            shutil.rmtree(r)


HERE = Path(__file__).resolve().parent
CA_PASS = "unit test passphrase 123"


def cert_section() -> None:
    import html as htmllib
    import re
    import smtplib
    import subprocess
    from datetime import datetime, timedelta, timezone
    from urllib.parse import unquote

    from scripts import cert_manager as cm

    print("\n8. Certificate manager: where it listens, and the CA passphrase")
    if not cm.find_openssl() or not shutil.which("bash") or not (HERE / "deploy" / "make-certs.sh").is_file():
        skip("the certificate manager checks", "openssl, bash or deploy/make-certs.sh not available here")
        return
    for bad in ("0.0.0.0", "::", "8.8.8.8", "192.168.1.5", "10.0.0.4", "abc"):
        try:
            cm.pick_bind_address(bad)
            refused = False
        except cm.ToolError:
            refused = True
        check(f"it refuses to listen on {bad!r}", refused)
    check("it accepts 127.0.0.1 and a Tailscale address", cm.pick_bind_address("127.0.0.1") == "127.0.0.1" and cm.pick_bind_address("100.101.102.103") == "100.101.102.103")
    sbin = Path(tempfile.mkdtemp(prefix="tsbin-"))
    old_path = os.environ["PATH"]
    try:
        for output, expect in (("100.100.1.2", "100.100.1.2"), ("8.8.8.8", "127.0.0.1"), ("garbage", "127.0.0.1")):
            (sbin / "tailscale").write_text(f'#!/usr/bin/env bash\necho "{output}"\n')
            (sbin / "tailscale").chmod(0o755)
            os.environ["PATH"] = f"{sbin}:{old_path}"
            check(f"by default it uses the Tailscale address only when it really is one (tailscale says {output!r})", cm.pick_bind_address() == expect)
        (sbin / "tailscale").unlink()
        check("without Tailscale it falls back to 127.0.0.1", cm.pick_bind_address() == "127.0.0.1")
    finally:
        os.environ["PATH"] = old_path
        shutil.rmtree(sbin)

    root = Path(tempfile.mkdtemp(prefix="certroot-"))
    (root / "deploy").mkdir()
    shutil.copyfile(HERE / "deploy" / "make-certs.sh", root / "deploy" / "make-certs.sh")
    subprocess.run(["bash", "deploy/make-certs.sh"], cwd=root, env=dict(os.environ, OFFERDESK_CA_PASS=CA_PASS), check=True, capture_output=True)
    os.environ[cm.PASS_ENV] = CA_PASS
    try:
        cm.verify_ca_passphrase(root / "certs" / "ca-private" / "ca.key", cm.PASS_ENV)
        ok = True
    except cm.ToolError:
        ok = False
    check("the right CA passphrase is accepted", ok)
    os.environ["WRONG_PASS_VAR"] = "not the passphrase"
    try:
        cm.verify_ca_passphrase(root / "certs" / "ca-private" / "ca.key", "WRONG_PASS_VAR")
        bad = False
    except cm.ToolError as exc:
        bad = "not the right CA passphrase" in str(exc)
    check("a wrong CA passphrase is refused at start-up, before any page exists", bad)
    os.environ.pop("WRONG_PASS_VAR")
    try:
        cm.verify_ca_passphrase(root / "certs" / "ca-private" / "ca.key", "NO_SUCH_VAR")
        empty = False
    except cm.ToolError as exc:
        empty = "empty" in str(exc)
    check("a missing passphrase variable gets its own clear message", empty)

    print("\n9. Certificate manager: classification and dates")
    check("status by days left: -1 expired, 0 and 30 soon, 31 ok",
          [cm.status_for(d) for d in (-1, 0, 30, 31)] == ["expired", "soon", "soon", "ok"])
    check("openssl dates with a one-digit day are understood", cm.parse_not_after("Nov  5 01:02:03 2027 GMT").day == 5 and cm.parse_not_after("Nov 30 09:21:18 2027 GMT").year == 2027)

    print("\n10. Certificate manager: access control")
    clock = [0.0]
    sent: list[dict] = []

    def fake_sender(settings, to, subject, body, filename, data):
        sent.append({"to": to, "subject": subject, "body": body, "filename": filename, "data": data})
        return "sent"
    settings = SimpleNamespace(mail_mode="smtp", smtp_host="smtp.test", smtp_port=587, smtp_user="od@test", smtp_password="x",
                               staff_public_origin="https://offerdesk.tail1234.ts.net:8443")
    mgr = cm.Manager(root, cm.PASS_ENV, settings, idle_minutes=20, sender=fake_sender, clock=lambda: clock[0])
    app = cm.create_app(mgr)
    c = app.test_client()
    r = c.get("/")
    check("without the link nothing is shown (403)", r.status_code == 403 and b"Device" not in r.data)
    check("a wrong token is refused", c.get("/?t=not-the-token").status_code == 403)
    r = c.get(f"/?t={mgr.token}")
    cookie = r.headers.get("Set-Cookie", "")
    check("the real link logs in once and sets a cookie that scripts cannot read", r.status_code == 302 and "HttpOnly" in cookie and "SameSite=Strict" in cookie, cookie)
    check("the page works with that session", c.get("/").status_code == 200)
    other = app.test_client()
    check("the same link used again (another browser, or from history) is dead", other.get(f"/?t={mgr.token}").status_code == 403)
    check("a forged cookie does not work", app.test_client().get("/", headers={"Cookie": "cm=forged"}).status_code == 403)
    check("odd bytes in a cookie give 403, not a crash", app.test_client().get("/", headers={"Cookie": "cm=\u00e9\u00e8"}).status_code == 403)
    r = c.post("/issue", data={"name": "forged-request", "days": "30"})
    check("a request without the form token (CSRF) is refused", r.status_code == 400)
    r = c.post("/issue", data={"name": "forged-request", "days": "30", "csrf": "wrong"})
    check("a request with a wrong form token is refused", r.status_code == 400)
    check("nothing was created by the forged requests", not list((root / "certs" / "clients").glob("*")) if (root / "certs" / "clients").exists() else True)
    r = c.get("/")
    h = r.headers
    check("every page is marked no-store, un-frameable, no referrer, with a strict content policy",
          h.get("Cache-Control") == "no-store" and h.get("X-Frame-Options") == "DENY" and h.get("Referrer-Policy") == "no-referrer"
          and "default-src 'none'" in h.get("Content-Security-Policy", ""))
    check("the 403 page is also protected", "default-src 'none'" in app.test_client().get("/").headers.get("Content-Security-Policy", ""))

    def post(path, **fields):
        return c.post(path, data={"csrf": mgr.csrf, **fields})

    def snapshot() -> list[str]:
        return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())

    print("\n11. Certificate manager: creating a certificate")
    before = snapshot()
    for bad_name in ("../evil", "ab", "a b", "x" * 41, "name/slash", "..", "con<script>", "a;rm -rf", ""):
        r = post("/issue", name=bad_name, days="30")
        check(f"a bad name is refused: {bad_name!r}", r.status_code == 400)
    for field, value in (("email", "not-an-email"), ("phone", "abc"), ("phone", "123"), ("days", "0"), ("days", "99999"), ("days", "x")):
        r = post("/issue", name="valid-name-1", days=value if field == "days" else "30", **({field: value} if field != "days" else {}))
        check(f"bad {field} is refused: {value!r}", r.status_code == 400)
    check("the refused requests created no file anywhere", snapshot() == before)
    for evil in ("../x", "a/b", "..", "a b", "x" * 50, "", "a\x00b", "..\\x"):
        try:
            mgr.path(evil, "p12")
            refused = False
        except cm.ToolError:
            refused = True
        check(f"the file-name guard itself rejects {evil!r} (a second layer behind the routes)", refused)
    check("and accepts an ordinary name", mgr.path("priya-laptop", "p12").parent.resolve() == (root / "certs" / "clients").resolve())

    r = post("/issue", name="priya-laptop", days="90", email="Priya@Example.org", phone="+91 98765-43210")
    check("a valid request redirects to the certificate page", r.status_code == 302 and r.headers["Location"] == "/cert/priya-laptop", r.status_code)
    clients = root / "certs" / "clients"
    check("the .p12 and the public .crt exist; the private PEM key is NOT kept", (clients / "priya-laptop.p12").is_file() and (clients / "priya-laptop.crt").is_file()
          and not (clients / "priya-laptop.key").exists())
    page = c.get("/cert/priya-laptop").get_data(as_text=True)
    pw = (re.search(r'id="pw">([A-Za-z0-9]+)</code>', page) or [None, ""])[1]
    check("the page shows a 20-character one-time password with a Copy button", len(pw) == 20 and "Copy password" in page)
    want = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%d %b %Y")
    check(f"the page shows the expiry date ({want})", want in page, re.sub(r"\s+", " ", page)[300:520])
    check("and how many days are left", re.search(r"\b(89|90) days left", page) is not None)
    p12, crt, ca = clients / "priya-laptop.p12", clients / "priya-laptop.crt", root / "certs" / "ca" / "ca.crt"
    openssl = cm.find_openssl()
    env, tmpc = cm._openssl_env()
    legacy = subprocess.run([openssl, "pkcs12", "-legacy", "-in", str(p12), "-passin", f"pass:{pw}", "-nokeys", "-noout"], capture_output=True, env=env)
    plain = subprocess.run([openssl, "pkcs12", "-in", str(p12), "-passin", f"pass:{pw}", "-nokeys", "-noout"], capture_output=True, env=env)
    check("the password shown really opens the .p12", legacy.returncode == 0 or plain.returncode == 0)
    wrong = subprocess.run([openssl, "pkcs12", "-legacy", "-in", str(p12), "-passin", "pass:wrongwrongwrong", "-nokeys", "-noout"], capture_output=True, env=env)
    check("a wrong password does not", wrong.returncode != 0)
    v = subprocess.run([openssl, "verify", "-CAfile", str(ca), str(crt)], capture_output=True, text=True, env=env)
    tmpc.cleanup()
    check("the certificate is signed by our CA", v.stdout.strip().endswith("OK"), v.stdout + v.stderr)
    r = post("/issue", name="priya-laptop", days="30")
    check("reusing a name is refused with an explanation", r.status_code == 400 and "already used" in r.get_data(as_text=True))

    print("\n12. Certificate manager: download, WhatsApp, email")
    r = c.get("/download/priya-laptop")
    check("download returns exactly the file, as an attachment, not cached",
          r.status_code == 200 and r.data == p12.read_bytes() and "attachment" in r.headers["Content-Disposition"] and r.headers["Cache-Control"] == "no-store")
    m = re.search(r'href="(https://wa\.me/[^"]+)"', page)
    link = htmllib.unescape(m.group(1)) if m else ""
    check("the WhatsApp button opens that person's chat (country code, no + or spaces)", link.startswith("https://wa.me/919876543210?text="), link[:60])
    text = unquote(link.split("text=", 1)[1]) if "text=" in link else ""
    check("the WhatsApp message carries the password and the expiry date but not the CA passphrase", pw in text and want in text and CA_PASS not in text)
    r = post("/issue", name="no-phone-pc", days="30", email="x@example.org")
    page2 = c.get("/cert/no-phone-pc").get_data(as_text=True)
    m2 = re.search(r'href="(https://wa\.me/[^"]+)"', page2)
    check("without a number WhatsApp opens its contact chooser", bool(m2) and htmllib.unescape(m2.group(1)).startswith("https://wa.me/?text="))
    sent.clear()
    r = post("/email/priya-laptop", to="priya@example.org")
    body_page = r.get_data(as_text=True)
    check("sending the email works and says the password was not included", r.status_code == 200 and "emailed to priya@example.org" in body_page and "password was not included" in body_page, body_page[:200])
    check("exactly one email was sent, to the right person, with the .p12 attached byte for byte",
          len(sent) == 1 and sent[0]["to"] == "priya@example.org" and sent[0]["filename"] == "priya-laptop.p12" and sent[0]["data"] == p12.read_bytes())
    mail_text = sent[0]["subject"] + sent[0]["body"] if sent else ""
    check("the email does NOT contain the password or the CA passphrase", pw not in mail_text and CA_PASS not in mail_text)
    check("it tells them the expiry date, the install steps and the dashboard address", want in mail_text and "Windows" in mail_text and "Mac" in mail_text and "offerdesk.tail1234.ts.net:8443" in mail_text)
    sent.clear()
    r = post("/email/priya-laptop", to="not an email")
    check("a bad recipient is refused and nothing is sent", r.status_code == 400 and not sent)
    r = post("/email/priya-laptop", to="")
    check("an empty recipient is refused", r.status_code == 400 and not sent)

    class FakeSMTP:
        made: list = []

        def __init__(self, host, port, timeout=None):
            self.host, self.port, self.calls = host, port, []
            FakeSMTP.made.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            self.calls.append("ehlo")

        def starttls(self, context=None):
            self.calls.append("starttls")

        def login(self, u, p):
            self.calls.append(("login", u))

        def send_message(self, msg):
            self.calls.append(("send", msg))
    real_smtp = smtplib.SMTP
    smtplib.SMTP = FakeSMTP
    try:
        how = cm.send_with_attachment(settings, "to@example.org", "subject", "body text", "f.p12", b"DATA-BYTES")
    finally:
        smtplib.SMTP = real_smtp
    smtp = FakeSMTP.made[0]
    names = [c_ if isinstance(c_, str) else c_[0] for c_ in smtp.calls]
    msg = smtp.calls[-1][1]
    atts = list(msg.iter_attachments())
    check("the real mail path: STARTTLS before login, then one message", how == "sent" and names == ["ehlo", "starttls", "ehlo", "login", "send"], str(names))
    check("the real mail path: the attachment is the .p12 bytes with the right name", len(atts) == 1 and atts[0].get_filename() == "f.p12" and atts[0].get_payload(decode=True) == b"DATA-BYTES")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        how = cm.send_with_attachment(SimpleNamespace(mail_mode="console"), "to@example.org", "subj", "body", "f.p12", b"x")
    check("in development mode (console) it prints instead of sending", how == "console" and "MAIL:console" in buf.getvalue())
    mgr_dev = cm.Manager(root, cm.PASS_ENV, SimpleNamespace(mail_mode="console", staff_public_origin=""), clock=lambda: clock[0])
    cdev = cm.create_app(mgr_dev).test_client()
    cdev.get(f"/?t={mgr_dev.token}")
    with contextlib.redirect_stdout(io.StringIO()):
        r = cdev.post("/email/priya-laptop", data={"csrf": mgr_dev.csrf, "to": "a@example.org"})
    check("and the page then says clearly that nothing was really sent", b"NOT sent" in r.data)

    print("\n13. Certificate manager: the list, deleting, closing")
    post("/issue", name="soon-expiring", days="10")
    rows = c.get("/").get_data(as_text=True)
    check("the list shows every certificate with its expiry", all(n in rows for n in ("priya-laptop", "no-phone-pc", "soon-expiring")))
    check("a certificate expiring within 30 days is flagged", re.search(r'class="soon">(9|10) days left', rows) is not None, re.sub(r"\s+", " ", rows)[600:900])
    names_in_order = re.findall(r"<tr><td>([a-z0-9-]+)</td>", rows)
    check("the list is ordered by expiry date, soonest first", names_in_order[0] == "soon-expiring", str(names_in_order))
    orig = p12.read_bytes()
    r = post("/download-delete/priya-laptop")
    check("'download and delete' returns the file and then removes it from the server",
          r.status_code == 200 and r.data == orig and not p12.exists() and not (clients / "priya-laptop.key").exists())
    check("the public certificate record stays (so the expiry is still listed)", crt.exists() and "priya-laptop" in c.get("/").get_data(as_text=True))
    check("it cannot be downloaded or emailed a second time", c.get("/download/priya-laptop").status_code == 404 and post("/download-delete/priya-laptop").status_code == 404
          and post("/email/priya-laptop", to="a@example.org").status_code == 404)
    after = c.get("/cert/priya-laptop").get_data(as_text=True)
    check("the page no longer shows a password for it", pw not in after and "removed" in after)
    post("/delete/no-phone-pc")
    check("'delete from the server' removes the file and keeps the record", not (clients / "no-phone-pc.p12").exists() and (clients / "no-phone-pc.crt").exists())
    check("a path trick in the address is a 404, not a file", c.get("/download/..%2f..%2f..%2fetc%2fpasswd").status_code == 404 and c.get("/cert/..").status_code == 404
          and c.get("/download/..").status_code == 404 and c.get("/cert/not-issued-yet").status_code == 404)

    print("\n14. Certificate manager: secrets never reach the disk; idle timeout; closing")
    leaked = []
    needles = [CA_PASS.encode(), pw.encode(), mgr.token.encode()]
    for p in root.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            leaked += [str(p.relative_to(root)) for n in needles if n in data]
    check("the CA passphrase, the .p12 password and the link token are in NO file on disk", not leaked, str(leaked))
    clock[0] = 0.0
    mgr.touch()
    check("it is not idle right after use", not mgr.idle_expired())
    clock[0] = 21 * 60.0
    check("after 21 idle minutes it expires", mgr.idle_expired())
    c.get("/")
    check("using the page resets the idle timer (it was expired a moment ago)", not mgr.idle_expired())
    mgr.touch()
    check("touching the manager resets the idle timer", not mgr.idle_expired())
    r = post("/quit")
    check("'Finish and close' says the passphrase is wiped", b"wiped" in r.data)
    check("afterwards the session is dead and the passphrase is gone from memory",
          c.get("/").status_code == 403 and cm.PASS_ENV not in os.environ and not mgr.secrets)

    print("\n15. Certificate manager: over a REAL http server (threads, cookies, redirects, shutting down)")
    import http.cookiejar
    import socket
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request
    from werkzeug.serving import make_server
    os.environ[cm.PASS_ENV] = CA_PASS
    mgr2 = cm.Manager(root, cm.PASS_ENV, settings, idle_minutes=20, sender=fake_sender)
    server = make_server("127.0.0.1", 0, cm.create_app(mgr2), threaded=True)
    mgr2.server = server
    port = server.server_port
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    base = f"http://127.0.0.1:{port}"
    try:
        home = opener.open(f"{base}/?t={mgr2.token}").read().decode()
        check("opening the one-time link over real HTTP lands on the page (redirect + cookie work)", "Device certificates" in home and any(ck.name == "cm" for ck in jar))
        token = re.search(r'name="csrf" value="([^"]+)"', home).group(1)
        body = urllib.parse.urlencode({"csrf": token, "name": "live-test-pc", "days": "30", "email": "", "phone": ""}).encode()
        detail_html = opener.open(urllib.request.Request(f"{base}/issue", data=body)).read().decode()
        live_pw = (re.search(r'id="pw">([A-Za-z0-9]+)</code>', detail_html) or [None, ""])[1]
        check("creating a certificate over real HTTP follows the redirect to its page with a password", len(live_pw) == 20 and "live-test-pc" in detail_html)
        dl = opener.open(f"{base}/download/live-test-pc")
        check("the download over real HTTP is the exact file with an attachment header",
              dl.read() == (root / "certs" / "clients" / "live-test-pc.p12").read_bytes() and "attachment" in dl.headers["Content-Disposition"])
        try:
            urllib.request.build_opener().open(f"{base}/")
            anon = 200
        except urllib.error.HTTPError as exc:
            anon = exc.code
        check("a visitor without the session gets 403 over real HTTP", anon == 403)
        detail_token = re.search(r'name="csrf" value="([^"]+)"', detail_html).group(1)
        opener.open(urllib.request.Request(f"{base}/quit", data=urllib.parse.urlencode({"csrf": detail_token}).encode())).read()
        th.join(5)
        check("'Finish and close' really stops the server", not th.is_alive())
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            still = True
        except OSError:
            still = False
        check("and the port is closed afterwards", not still)
    finally:
        server.server_close()
    shutil.rmtree(root)


def main() -> int:
    if os.name == "nt":                                  # these checks use bash, openssl and a fake docker script: Linux only
        print("  SKIP  Linux-only checks. On Windows run:  bash scripts/run_linux_checks.sh   (runs them in Docker, as CI does)")
        return 0
    staff_section()
    cert_section()
    print(f"\n{PASSED} passed, {FAILED} failed" + (f", {SKIPPED} skipped" if SKIPPED else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
