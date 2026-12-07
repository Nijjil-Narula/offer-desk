"""Self-check for certificate revocation (scripts.cert_revoke) against the project's real nginx config.

    python revoke_check.py

Uses a THROW-AWAY encrypted CA in a temp folder (never your real certs/). Proves, with real TLS connections:
  issue a certificate (scripts.issue_device_cert) -> connect OK -> revoke it (scripts.cert_revoke) -> the CRL lists its serial
  -> NOT yet reloaded: nginx still lets it in (so the reload step matters) -> reload nginx -> connect REFUSED
  -> a second, unrevoked certificate still works -> a wrong CA passphrase changes nothing -> a short-lived list is flagged.
Needs Docker and openssl (Git for Windows has one). Nothing it makes lasts."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from scripts import cert_revoke as cr
from scripts.issue_device_cert import find_openssl, issue

ROOT = Path(__file__).resolve().parent
PASSED = FAILED = 0
NET, EDGE, UP = "revokecheck_net", "revokecheck_nginx", "oauth2-proxy"
NGINX_IMG, PY_IMG, CURL_IMG = "nginx:1.27-alpine", "python:3.12-alpine", "curlimages/curl:latest"
PASS_ENV, PW = "REVOKECHECK_CA_PASS", "throwaway-passphrase-1"
STANDIN = ("import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(302)\n"
           "        self.send_header('Location','https://accounts.google.com/x')\n        self.end_headers()\n    def log_message(self,*a): pass\n"
           "http.server.HTTPServer(('0.0.0.0',4180),H).serve_forever()\n")


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def sh(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, **kw)


def connect(work: Path, name: str) -> str:
    """HTTP status seen through the throw-away nginx with this device certificate ('none' = the TLS handshake was refused)."""
    cmd = (f"curl -sk -m 10 -D - -o /dev/null --cert /w/certs/clients/{name}.crt --key /w/certs/clients/{name}.key https://{EDGE}:8443/ ; true")
    r = sh(["docker", "run", "--rm", "--network", NET, "-v", f"{work}:/w:ro", "--entrypoint", "sh", CURL_IMG, "-c", cmd])
    m = re.search(r"HTTP/\S+ (\d+)", r.stdout)
    return m.group(1) if m else "none"


def main() -> int:
    openssl = find_openssl()
    if not openssl or sh(["docker", "version"]).returncode != 0:
        print("  SKIP  openssl or Docker is not available")
        return 0
    work = Path(tempfile.mkdtemp(prefix="revokecheck-"))
    os.environ[PASS_ENV] = PW
    try:
        (work / "certs" / "ca").mkdir(parents=True)
        (work / "certs" / "ca-private").mkdir()
        env = dict(os.environ)
        # a throw-away CA whose key is protected by a passphrase, like the real one
        for args in (["genrsa", "-aes256", "-passout", f"env:{PASS_ENV}", "-out", str(work / "certs/ca-private/ca.key"), "2048"],
                     ["req", "-x509", "-new", "-key", str(work / "certs/ca-private/ca.key"), "-passin", f"env:{PASS_ENV}", "-days", "30",
                      "-subj", "/CN=throwaway device CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                      "-out", str(work / "certs/ca/ca.crt")]):
            cnf = work / "o.cnf"
            cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=x\n", encoding="ascii")
            r = subprocess.run([openssl, *args], capture_output=True, text=True, env={**env, "OPENSSL_CONF": str(cnf)})
            assert r.returncode == 0, r.stderr
        print("1. Issue two certificates with the project's own tool, build the first (empty) list")
        for n in ("device-one", "device-two"):
            issue(n, ca_cert=work / "certs/ca/ca.crt", ca_key=work / "certs/ca-private/ca.key", out_dir=work / "certs/clients", days=30, ca_pass_env=PASS_ENV, keep_pem=True)
        cr.rebuild_crl(work, openssl, PASS_ENV)
        check("the first revocation list was written", (work / "certs/ca/ca.crl").is_file() and cr.revoked_serials(work) == [])
        check("the list reports about 180 days left", 170 <= (cr.crl_days_left(work, openssl) or 0) <= 180)

        # a server certificate for the throw-away nginx
        r = subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(work / "s.key"),
                            "-out", str(work / "s.crt")], capture_output=True, text=True, env={**env, "OPENSSL_CONF": str(work / "o.cnf")})
        assert r.returncode == 0, r.stderr
        for sub in ("server", "tailscale"):
            (work / "certs" / sub).mkdir(exist_ok=True)
        shutil.copy(work / "s.crt", work / "certs/server/server.pem"); shutil.copy(work / "s.key", work / "certs/server/server-key.pem")
        shutil.copy(work / "s.crt", work / "certs/tailscale/live.crt"); shutil.copy(work / "s.key", work / "certs/tailscale/live.key")
        (work / "live").mkdir()
        (work / "standin.py").write_text(STANDIN, encoding="utf-8")
        os.chmod(work, 0o755)           # mkdtemp makes it 0700: the nginx and curl containers (other users) could not even enter it on a Linux host
        for p in work.rglob("*"):
            try:
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
            except OSError:
                pass
        sh(["docker", "network", "rm", NET]); sh(["docker", "network", "create", NET]); sh(["docker", "rm", "-f", UP, EDGE])
        assert sh(["docker", "run", "-d", "--name", UP, "--network", NET, "--network-alias", UP, "-v", f"{work}/standin.py:/s.py:ro", PY_IMG, "python", "/s.py"]).returncode == 0
        r = sh(["docker", "run", "-d", "--name", EDGE, "--network", NET, "-v", f"{ROOT}/nginx/nginx.conf:/etc/nginx/nginx.conf:ro",
                "-v", f"{ROOT}/nginx/snippets:/etc/nginx/snippets:ro", "-v", f"{work}/certs:/etc/nginx/certs:ro", "-v", f"{work}/live:/etc/nginx/live:ro", NGINX_IMG])
        assert r.returncode == 0, r.stderr
        time.sleep(3)
        check("the project's real nginx config loads with the list", sh(["docker", "exec", EDGE, "nginx", "-t"]).returncode == 0)

        print("\n2. Before revoking")
        check("device-one connects (302 to Google)", connect(work, "device-one") == "302")
        check("device-two connects (302 to Google)", connect(work, "device-two") == "302")

        print("\n3. Revoke device-one")
        os.environ[PASS_ENV] = "the-wrong-passphrase"
        try:
            cr.revoke(work, "device-one", openssl, PASS_ENV)
            wrong_refused = False
        except Exception:
            wrong_refused = True
        os.environ[PASS_ENV] = PW
        check("a WRONG CA passphrase is refused and nothing is revoked", wrong_refused and cr.revoked_serials(work) == [])
        serial = cr.revoke(work, "device-one", openssl, PASS_ENV)
        check("device-one's serial is now in the CA database as revoked", serial in cr.revoked_serials(work), str(cr.revoked_serials(work)))
        out = subprocess.run([openssl, "crl", "-in", str(work / "certs/ca/ca.crl"), "-noout", "-text"], capture_output=True, text=True,
                             env={**env, "OPENSSL_CONF": str(work / "o.cnf")}).stdout
        check("the signed list names that serial", serial.lstrip("0").lower() in out.lower().replace(":", ""), out[-300:])
        check("revoking it again is harmless (still exactly one entry)", cr.revoke(work, "device-one", openssl, PASS_ENV) == serial and len(cr.revoked_serials(work)) == 1)
        check("the CRL was written to the same file nginx has mounted", (work / "certs/ca/ca.crl").stat().st_size > 0)

        print("\n4. nginx must be reloaded to read the new list")
        check("BEFORE the reload nginx still lets device-one in (so the reload step is needed, not decoration)", connect(work, "device-one") == "302")
        rl = sh(["docker", "exec", EDGE, "sh", "-c", "nginx -t && nginx -s reload"])
        check("nginx -t and reload succeed", rl.returncode == 0, rl.stderr[-200:])
        time.sleep(2)
        check("AFTER the reload device-one is REFUSED", connect(work, "device-one") != "302", connect(work, "device-one"))
        check("device-two still connects (only the revoked one is cut off)", connect(work, "device-two") == "302")

        print("\n5. The expiry warning")
        cr.rebuild_crl(work, openssl, PASS_ENV, days=1)
        left = cr.crl_days_left(work, openssl)
        check("a list valid for 1 day is reported as having under 30 days left (live_verify would warn)", left is not None and left < cr.WARN_DAYS, str(left))
    finally:
        sh(["docker", "rm", "-f", UP, EDGE]); sh(["docker", "network", "rm", NET])
        os.environ.pop(PASS_ENV, None)
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
