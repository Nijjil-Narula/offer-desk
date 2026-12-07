"""Self-check for scripts/staff_access.py. Synthetic data only.

    venv\\Scripts\\python.exe -m scripts.staff_access_check        (Docker; the real-stack part also needs the stack running)

Part A: a THROW-AWAY nginx runs the project's real nginx.conf and snippets (a throw-away CA, stand-ins for oauth2-proxy and app). Each switch is
made with the real tool and its effect is proven with real TLS requests: no certificate / with a certificate / forged identity headers, in all four
states. Also: both-off refused without the flags, a failing `nginx -t` rolls back, an audit failure refuses a lowering switch.
Part B: the same tool against the REAL running stack (restarts the app four times): behaviour through the real nginx, `status` wording, audit rows
with no personal data. It always ends with both switches ON."""
from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import mtls_check as M                      # throw-away CA / certificate helpers
from scripts import staff_access as S

ROOT = Path(__file__).resolve().parent.parent
PASSED = FAILED = 0
NET, EDGE = "staffaccess_net", "staffaccess_nginx"
STANDIN = r'''
import http.server, os
WHO = os.environ["WHO"]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        h = self.headers
        self.send_response(302 if WHO == "oauth2-proxy" else 200)
        if WHO == "oauth2-proxy":
            self.send_header("Location", "https://accounts.google.com/o/oauth2/v2/auth?stub=1")
        self.send_header("X-Who", WHO)
        self.send_header("X-Seen-Email", h.get("X-Forwarded-Email", "(none)"))
        self.send_header("X-Seen-Auth", h.get("Authorization", "(none)"))
        self.send_header("X-Seen-Tailscale", h.get("Tailscale-User-Login", "(none)"))
        self.send_header("X-Seen-Device", h.get("X-Device-Verified", "(none)"))
        body = b"TA PAGE" if WHO == "app" else b""
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("0.0.0.0", 4180 if WHO == "oauth2-proxy" else 5000), H).serve_forever()
'''
FORGED = ["-H 'X-Forwarded-Email: boss@example.org'", "-H 'Authorization: Bearer forged'", "-H 'Tailscale-User-Login: boss@example.org'", "-H 'X-Device-Verified: true'"]


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def hit(work: Path, cert: bool, extra: list[str] | None = None) -> dict:
    c = "--cert /w/ourdevice.crt --key /w/ourdevice.key " if cert else ""
    r = M.sh(["docker", "run", "--rm", "--network", NET, "-v", f"{work}:/w", "-w", "/w", "--entrypoint", "sh", "curlimages/curl:latest", "-c",
              f"curl -sk -m 10 -i {c}{' '.join(extra or [])} https://{EDGE}:8443/; echo EXIT=$?"])
    out = r.stdout
    code = re.search(r"HTTP/\S+ (\d+)", out)
    seen = {k: (re.search(rf"(?im)^X-Seen-{k}: (.*)$", out) or [None, None])[1] for k in ("Email", "Auth", "Tailscale", "Device")}
    who = re.search(r"(?im)^X-Who: (.*)$", out)
    return {"code": code.group(1) if code else "none", "who": who.group(1).strip() if who else None, "seen": {k: (v or "").strip() for k, v in seen.items()},
            "ta": "TA PAGE" in out, "google": "accounts.google.com" in out}


def stripped_ok(r: dict, device: str) -> bool:
    s = r["seen"]
    return s["Email"] == "(none)" and s["Auth"] == "(none)" and s["Tailscale"] == "(none)" and s["Device"] == device


def part_a() -> None:
    print("A. A throw-away nginx with the project's real config: every switch changes real behaviour")
    if M.sh(["docker", "version"]).returncode != 0:
        print("  SKIP  Docker is not available")
        return
    work = Path(tempfile.mkdtemp(prefix="staffaccess-"))
    try:
        M.make_ca(work, "ourca"); M.make_client(work, "ourca", "ourdevice")
        M.ssl(work, "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -keyout server-key.pem -out server.pem && "
                    "mkdir -p certs/server certs/ca certs/tailscale live && cp server.pem server-key.pem certs/server/ && cp ourca.crt certs/ca/ca.crt && "
                    "cp server.pem certs/tailscale/live.crt && cp server-key.pem certs/tailscale/live.key && "
                    "mkdir -p db && : > db/index.txt && echo 01 > db/crlnumber && printf '[ca]\\ndefault_ca=c\\n[c]\\ndatabase=db/index.txt\\ncrlnumber=db/crlnumber\\n"
                    "certificate=ourca.crt\\nprivate_key=ourca.key\\ndefault_md=sha256\\ndefault_crl_days=30\\n' > ca.cnf && "
                    "openssl ca -config ca.cnf -gencrl -out certs/ca/ca.crl && chmod -R a+r .")
        snippets = work / "snippets"
        shutil.copytree(ROOT / "nginx" / "snippets", snippets)
        (snippets / "staff-access.conf").write_text(S.render(True, True), encoding="utf-8", newline="\n")
        (work / "standin.py").write_text(STANDIN, encoding="utf-8")
        M.sh(["docker", "network", "rm", NET]); M.sh(["docker", "network", "create", NET]); M.sh(["docker", "rm", "-f", EDGE, "sa_oauth", "sa_app"])
        for name, alias in (("sa_oauth", "oauth2-proxy"), ("sa_app", "app")):
            r = M.sh(["docker", "run", "-d", "--name", name, "--network", NET, "--network-alias", alias, "-e", f"WHO={alias}", "-v", f"{work}/standin.py:/s.py:ro", M.PY_IMG, "python", "/s.py"])
            assert r.returncode == 0, r.stderr
        r = M.sh(["docker", "run", "-d", "--name", EDGE, "--network", NET, "-v", f"{ROOT}/nginx/nginx.conf:/etc/nginx/nginx.conf:ro",
                  "-v", f"{snippets}:/etc/nginx/snippets:ro", "-v", f"{work}/certs:/etc/nginx/certs:ro", "-v", f"{work}/live:/etc/nginx/live:ro", M.NGINX_IMG])
        assert r.returncode == 0, r.stderr
        time.sleep(3)

        env_file = work / "test.env"
        env_file.write_text("X=1\nREQUIRE_DEVICE_CERT=true\nREQUIRE_STAFF_LOGIN=true\n", encoding="utf-8")
        calls: dict = {"restart": 0, "audit": []}
        say_out: list[str] = []

        def nginx(args):
            r = M.sh(["docker", "exec", EDGE, "nginx", *args])
            return r.returncode, r.stdout + r.stderr

        def restart():
            calls["restart"] += 1
            return True, "app restarted (test double)"

        def audit(sw, st):
            calls["audit"].append((sw, st))

        ctx = S.Ctx(env_file=env_file, access_file=snippets / "staff-access.conf", environ={}, nginx=nginx, restart_app=restart,
                    app_env=lambda: None, audit=audit, say=say_out.append)

        def do(what, state, flag=False, env=None) -> int:
            ctx.environ = env or {}
            say_out.clear()
            rc = S.switch(ctx, what, state, flag)
            time.sleep(1.5)
            return rc

        print("\n1. Both ON (the default): no certificate refused, a certificate reaches the Google redirect")
        r = hit(work, False)
        check("no certificate: refused (400), never reaches the login proxy", r["code"] == "400" and r["who"] is None, str(r))
        r = hit(work, True)
        check("a valid certificate: reaches Google (302 from oauth2-proxy)", r["code"] == "302" and r["who"] == "oauth2-proxy" and r["google"], str(r))
        r = hit(work, True, FORGED)
        check("forged identity headers are stripped; the proxy sees nginx's own device value (true)", stripped_ok(r, "true") and r["who"] == "oauth2-proxy", str(r))
        r = hit(work, False, FORGED)
        check("a forged 'device verified: true' WITHOUT a certificate still gets nowhere", r["code"] == "400" and r["who"] is None, str(r))

        print("\n2. mtls off (login stays on)")
        rc = do("mtls", "off")
        check("the switch works, .env and the generated file are in step", rc == 0 and S.parse_state(ctx.access_file.read_text()) == (False, True) and "REQUIRE_DEVICE_CERT=false" in env_file.read_text())
        r = hit(work, False)
        check("no certificate now reaches the Google redirect", r["code"] == "302" and r["who"] == "oauth2-proxy" and r["google"], str(r))
        r = hit(work, False, FORGED)
        check("forged headers are stripped; the forged device-verified 'true' is overwritten with false", stripped_ok(r, "false") and r["who"] == "oauth2-proxy", str(r))
        check("the app was restarted and an audit row was recorded for the switch", calls["restart"] == 1 and calls["audit"] == [("mtls", "off")], str(calls))

        print("\n3. mtls on, login off")
        do("mtls", "on")
        rc = do("login", "off")
        check("login off works (the other switch is on)", rc == 0 and S.parse_state(ctx.access_file.read_text()) == (True, False) and "REQUIRE_STAFF_LOGIN=false" in env_file.read_text())
        r = hit(work, False)
        check("no certificate: still refused", r["code"] == "400" and r["who"] is None, str(r))
        r = hit(work, True)
        check("a certificate with login off reaches the TA page (the app, not oauth2-proxy)", r["code"] == "200" and r["who"] == "app" and r["ta"], str(r))
        r = hit(work, True, FORGED)
        check("forged identity headers are stripped before the app sees them", stripped_ok(r, "true") and r["who"] == "app", str(r))

        print("\n4. Both off is refused, unless BOTH the flag and the environment variable are given")
        before = (ctx.access_file.read_text(), env_file.read_text())
        rc = do("mtls", "off")
        check("mtls off while login is off: REFUSED without the flag, nothing changed", rc == 2 and (ctx.access_file.read_text(), env_file.read_text()) == before and "REFUSED" in "\n".join(say_out))
        rc = do("mtls", "off", flag=True)
        check("the flag alone is not enough", rc == 2 and (ctx.access_file.read_text(), env_file.read_text()) == before)
        rc = do("mtls", "off", flag=False, env={"ALLOW_OPEN_STAFF_DOOR": "1"})
        check("the environment variable alone is not enough", rc == 2 and (ctx.access_file.read_text(), env_file.read_text()) == before)
        rc = do("mtls", "off", flag=True, env={"ALLOW_OPEN_STAFF_DOOR": "1"})
        check("with the flag AND the variable it is allowed, with a loud warning", rc == 0 and "DOOR IS OPEN" in "\n".join(say_out) and S.parse_state(ctx.access_file.read_text()) == (False, False), "\n".join(say_out))
        r = hit(work, False)
        check("door open: no certificate reaches the TA page", r["code"] == "200" and r["who"] == "app" and r["ta"], str(r))
        r = hit(work, False, FORGED)
        check("even open, forged identity headers are stripped and the forged device-verified is overwritten", stripped_ok(r, "false") and r["who"] == "app", str(r))
        do("login", "on")
        r = hit(work, False)
        check("login on again (mtls still off): no certificate reaches Google", r["code"] == "302" and r["who"] == "oauth2-proxy", str(r))

        print("\n5. A failing nginx -t rolls back; a failing audit refuses a lowering switch")
        do("mtls", "on")
        snap = (ctx.access_file.read_text(), env_file.read_text())
        restarts, reloads = calls["restart"], []
        ctx_bad = S.Ctx(env_file=env_file, access_file=ctx.access_file, environ={}, nginx=lambda a: (1, "forced test failure") if a == ["-t"] else (reloads.append(a) or (0, "")),
                        restart_app=restart, app_env=lambda: None, audit=audit, say=say_out.append)
        say_out.clear()
        rc = S.switch(ctx_bad, "mtls", "off")
        check("nginx -t failed: the previous file is restored, .env untouched, no restart, no reload, and it says so",
              rc == 1 and (ctx.access_file.read_text(), env_file.read_text()) == snap and calls["restart"] == restarts and not reloads and "nginx -t FAILED" in "\n".join(say_out), "\n".join(say_out))
        n_audit = len(calls["audit"])

        def bad_audit(sw, st):
            raise RuntimeError("database down")

        ctx_aud = S.Ctx(env_file=env_file, access_file=ctx.access_file, environ={}, nginx=nginx, restart_app=restart, app_env=lambda: None, audit=bad_audit, say=say_out.append)
        say_out.clear()
        rc = S.switch(ctx_aud, "login", "off")
        check("audit row cannot be written: the LOWERING switch is refused and rolled back", rc == 1 and (ctx.access_file.read_text(), env_file.read_text()) == snap and "REFUSED" in "\n".join(say_out), "\n".join(say_out))
        rc = do("mtls", "on")
        check("a switch to the same state is a no-op (no restart, no audit row)", rc == 0 and len(calls["audit"]) == n_audit)
        check("every audit record is (switch, state) only", all(len(a) == 2 and a[0] in ("mtls", "login") and a[1] in ("on", "off") for a in calls["audit"]))
        check("both ON again at the end of part A", S.parse_state(ctx.access_file.read_text()) == (True, True))
    finally:
        M.sh(["docker", "rm", "-f", EDGE, "sa_oauth", "sa_app"])
        M.sh(["docker", "network", "rm", NET])
        M.remove_tree(work)


def real_hit(want_refused: bool = False) -> tuple[str, str]:
    """One request to the real door. A reload is graceful (old workers finish first), so poll up to ~15 s for the new answer."""
    for _ in range(15):
        r = subprocess.run(["curl", "-sk", "-m", "10", "-i", "https://127.0.0.1:8443/"], capture_output=True, text=True)
        m = re.search(r"HTTP/\S+ (\d+)", r.stdout)
        code = m.group(1) if m else "none"
        if (code == "400") == want_refused:
            break
        time.sleep(1)
    return code, r.stdout


def audit_rows() -> list[tuple[str, str]]:
    from core.config import load_settings
    from core.db import connect_app
    conn = connect_app(load_settings())
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, actor, detail FROM audit_log WHERE action = 'staff_access_switch' ORDER BY id")
            return cur.fetchall()
    finally:
        conn.close()


def part_b() -> None:
    print("\nB. The REAL stack (the app is restarted by each switch)")
    if os.environ.get("CI", "").lower() == "true":
        print("  SKIP  CI: part B switches the real local stack (restarts the app); it is for the laptop only")
        return
    up = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}}", S.NGINX_CONTAINER], capture_output=True, text=True).stdout.strip() == "running"
    if not up:
        print("  SKIP  the stack is not running")
        return
    out: list[str] = []
    ctx = S.Ctx(say=out.append)
    pii = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+|\b\d{10}\b")
    try:
        S.main(["mtls", "on"], ctx); S.main(["login", "on"], ctx)
        out.clear()
        check("baseline: status says both ON and everything is in step", S.main(["status"], ctx) == 0 and "Both ON" in "\n".join(out), "\n".join(out))
        before = len(audit_rows())
        S.main(["mtls", "off"], ctx)
        code, text = real_hit()
        check("REAL nginx, mtls off: no certificate reaches the login proxy (302/Google, not refused)", code in ("302", "303") or "accounts.google" in text or "oauth2" in text.lower(), f"{code}")
        out.clear()
        check("status reads the live nginx and the running app: MTLS OFF, all three agree", S.main(["status"], ctx) == 0 and "MTLS OFF" in "\n".join(out), "\n".join(out))
        S.main(["mtls", "on"], ctx)
        code, text = real_hit(True)
        check("REAL nginx, mtls on: no certificate is refused", code == "400" or code == "none", code)
        S.main(["login", "off"], ctx)
        out.clear()
        rc = S.main(["status"], ctx)
        check("status says: LOGIN OFF: everyone is treated as TA, approver steps unavailable.",
              rc == 0 and "LOGIN OFF: everyone is treated as TA, approver steps unavailable." in "\n".join(out), "\n".join(out))
        code, _ = real_hit(True)
        check("REAL nginx, mtls on + login off: no certificate is still refused", code == "400" or code == "none", code)
        S.main(["login", "on"], ctx)
        out.clear()
        check("both ON again: status in step", S.main(["status"], ctx) == 0 and "Both ON" in "\n".join(out), "\n".join(out))
        code, _ = real_hit(True)
        check("REAL nginx, both ON: no certificate is refused", code == "400" or code == "none", code)
        rows = audit_rows()[before:]
        check("four audit rows were written (mtls off, mtls on, login off, login on), in order",
              [json.loads(r[2]) for r in rows] == [{"state": "off", "switch": "mtls"}, {"state": "on", "switch": "mtls"}, {"state": "off", "switch": "login"}, {"state": "on", "switch": "login"}], str(rows))
        check("they name the OS user and hold no personal data (no email, no phone)", all(r[1] == getpass.getuser() and not pii.search(r[2]) for r in rows))
    finally:
        S.main(["mtls", "on"], S.Ctx(say=lambda m: None)); S.main(["login", "on"], S.Ctx(say=lambda m: None))      # always end with both ON
        mt, lg = S.current(S.Ctx())
        check("the real stack ends with BOTH switches ON (file and .env)", mt and lg and S.env_flag(S.Ctx(), "mtls") and S.env_flag(S.Ctx(), "login"))


def main() -> int:
    part_a()
    part_b()
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
