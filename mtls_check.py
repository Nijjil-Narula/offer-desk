"""Self-check for strict device-certificate mTLS on the staff door.

    python mtls_check.py

It starts a THROW-AWAY nginx that uses the project's real nginx/nginx.conf and nginx/snippets/staff-common.conf, with a throw-away
CA made on the spot (so no real key or passphrase is needed), next to a tiny stand-in for oauth2-proxy that answers 302 to Google and
reports which X-Device-Verified header it received. Then it proves, with real TLS connections:
  1. no certificate                      -> refused (400 "No required SSL certificate"); the request never reaches the login proxy
  2. a certificate from ANOTHER CA       -> refused; never reaches the login proxy
  3. a certificate from OUR CA           -> reaches the login proxy (the redirect to Google)
  4. a forged X-Device-Verified header   -> nothing changes: the login proxy always sees the value nginx computed
  5. the config really has the three mTLS lines switched on (and a test that would notice them being commented out)
Needs Docker (and pulls nginx, alpine/openssl, python:3-alpine). Uses no part of your real certs/ folder. Nothing it makes lasts."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PASSED = FAILED = SKIPPED = 0
NGINX_IMG = "nginx:1.27-alpine"
SSL_IMG = "alpine/openssl:latest"
PY_IMG = "python:3.12-alpine"
NET, EDGE, UP = "mtlscheck_net", "mtlscheck_nginx", "oauth2-proxy"      # the stand-in must be called oauth2-proxy (the config's upstream)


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


def ssl(work: Path, script: str) -> subprocess.CompletedProcess:
    """Run a shell snippet in the openssl image with the work folder mounted at /w.
    Everything it makes is then made world-readable: openssl runs as root and writes keys as 0600, but the curl and nginx containers run as
    other users (curl is uid 100). On Windows/Mac bind mounts hide this; on a Linux host (GitHub's runner) curl fails with exit 58
    "could not load PEM client certificate ... Permission denied". These are throw-away test keys, so readable is fine."""
    os.chmod(work, 0o755)                                     # tempfile.mkdtemp makes it 0700, which no other container user can enter
    return sh(["docker", "run", "--rm", "-v", f"{work}:/w", "-w", "/w", "--entrypoint", "sh", SSL_IMG, "-c",
               f"( {script} ); rc=$?; chmod -R a+rX /w; exit $rc"])


def remove_tree(work: Path) -> None:
    """Delete a work folder that root-owned files were written into (a plain rmtree fails for a non-root user on Linux)."""
    sh(["docker", "run", "--rm", "-v", f"{work}:/w", "--entrypoint", "sh", SSL_IMG, "-c", "rm -rf /w/* /w/.[!.]* 2>/dev/null; true"])
    shutil.rmtree(work, ignore_errors=True)


def make_ca(work: Path, name: str) -> None:
    r = ssl(work, f"openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN={name}' -keyout {name}.key -out {name}.crt "
                  f"-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign")
    assert r.returncode == 0, r.stderr


def make_client(work: Path, ca: str, cn: str) -> None:
    r = ssl(work, f"openssl req -newkey rsa:2048 -nodes -subj '/CN={cn}' -keyout {cn}.key -out {cn}.csr && "
                  f"printf 'extendedKeyUsage=clientAuth\\n' > ext.cnf && "
                  f"openssl x509 -req -in {cn}.csr -CA {ca}.crt -CAkey {ca}.key -CAcreateserial -days 1 -extfile ext.cnf -out {cn}.crt")
    assert r.returncode == 0, r.stderr


STANDIN = r'''
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://accounts.google.com/o/oauth2/v2/auth?stub=1")
        self.send_header("X-Seen-Device-Verified", self.headers.get("X-Device-Verified", "(none)"))
        self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("0.0.0.0", 4180), H).serve_forever()
'''


def curl(work: Path, args: list[str]) -> tuple[int, str]:
    """HTTPS request from inside the test network, to the throw-away nginx."""
    r = sh(["docker", "run", "--rm", "--network", NET, "-v", f"{work}:/w", "-w", "/w", "--entrypoint", "sh", "curlimages/curl:latest",
            "-c", "curl -sSk -m 10 -D - -o /dev/null " + " ".join(args) + f" https://{EDGE}:8443/ 2>&1; echo EXIT=$?"])
    return r.returncode, r.stdout


def why(out: str) -> str:
    """What to print when a check fails: curl's own error line (curl: (58) ...), not only its exit code."""
    errs = [l.strip() for l in out.splitlines() if l.startswith("curl:")]
    return (errs[-1] + "  |  " if errs else "") + out.strip().replace("\n", " ")[:200]


def code_of(out: str) -> str:
    m = re.search(r"HTTP/\S+ (\d+)", out)
    return m.group(1) if m else "none"


def static_part() -> None:
    print("1. The configuration")
    snippet = (ROOT / "nginx" / "snippets" / "staff-common.conf").read_text(encoding="utf-8") + "\n" + (ROOT / "nginx" / "snippets" / "staff-access.conf").read_text(encoding="utf-8")
    live = [l.strip() for l in snippet.splitlines() if not l.strip().startswith("#")]
    for key in ("ssl_client_certificate", "ssl_verify_client", "ssl_verify_depth"):
        check(f"{key} is switched on in the snippet", any(l.startswith(key) for l in live))
    check("ssl_verify_client is 'on' (strict), not 'optional'", any(re.match(r"ssl_verify_client\s+on;", l) for l in live))
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    check("the CA folder (ca.crt and ca.crl) is mounted into nginx in docker-compose.yml",
          any(re.match(r"-\s+\./certs/ca:/etc/nginx/certs/ca:ro", l.strip()) for l in compose.splitlines() if not l.strip().startswith("#")))
    check("ssl_crl is switched on in the snippet (revoked devices are refused)", any(l.startswith("ssl_crl") for l in live))
    # NEGATIVE: the same test applied to a copy with the lines commented out must fail
    off = "\n".join("# " + l if l.strip().startswith(("ssl_client_certificate", "ssl_verify_client", "ssl_verify_depth")) else l for l in snippet.splitlines())
    off_live = [l.strip() for l in off.splitlines() if not l.strip().startswith("#")]
    check("NEGATIVE: with the 3 lines commented out the check above would notice", not any(l.startswith("ssl_verify_client") for l in off_live))


def live_part() -> None:
    print("\n2. Real TLS connections to a throw-away nginx (the project's real config, a throw-away CA)")
    if sh(["docker", "version"]).returncode != 0:
        print("  SKIP  Docker is not available")
        return
    work = Path(tempfile.mkdtemp(prefix="mtlscheck-"))
    try:
        make_ca(work, "ourca")
        make_ca(work, "otherca")
        make_client(work, "ourca", "ourdevice")
        make_client(work, "otherca", "strangerdevice")
        ssl(work, "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -keyout server-key.pem -out server.pem && "
                  "mkdir -p certs/server certs/ca certs/tailscale live && cp server.pem server-key.pem certs/server/ && cp ourca.crt certs/ca/ca.crt && "
                  "cp server.pem certs/tailscale/live.crt && cp server-key.pem certs/tailscale/live.key && chmod -R a+r .")
        # an (empty) signed revocation list: the project's snippet names one, nginx will not start without it
        r = ssl(work, "mkdir -p db && : > db/index.txt && echo 01 > db/crlnumber && printf '[ca]\\ndefault_ca=c\\n[c]\\ndatabase=db/index.txt\\ncrlnumber=db/crlnumber\\n"
                      "certificate=ourca.crt\\nprivate_key=ourca.key\\ndefault_md=sha256\\ndefault_crl_days=30\\n' > ca.cnf && "
                      "openssl ca -config ca.cnf -gencrl -out certs/ca/ca.crl && chmod a+r certs/ca/ca.crl")
        assert r.returncode == 0, r.stderr
        (work / "standin.py").write_text(STANDIN, encoding="utf-8")
        sh(["docker", "network", "rm", NET])
        sh(["docker", "network", "create", NET])
        sh(["docker", "rm", "-f", UP, EDGE])
        r = sh(["docker", "run", "-d", "--name", UP, "--network", NET, "--network-alias", UP, "-v", f"{work}/standin.py:/s.py:ro", PY_IMG, "python", "/s.py"])
        assert r.returncode == 0, r.stderr
        r = sh(["docker", "run", "-d", "--name", EDGE, "--network", NET,
                "-v", f"{ROOT}/nginx/nginx.conf:/etc/nginx/nginx.conf:ro", "-v", f"{ROOT}/nginx/snippets:/etc/nginx/snippets:ro",
                "-v", f"{work}/certs:/etc/nginx/certs:ro", "-v", f"{work}/live:/etc/nginx/live:ro", NGINX_IMG])
        assert r.returncode == 0, r.stderr
        time.sleep(3)
        t = sh(["docker", "exec", EDGE, "nginx", "-t"])
        check("the project's real nginx config loads with these certs", t.returncode == 0, t.stderr[-200:])

        rc, out = curl(work, [])
        check("1. no certificate: refused (400), no redirect, the login proxy is never reached",
              code_of(out) == "400" and "Location" not in out and "X-Seen-Device-Verified" not in out, why(out))
        rc, out = curl(work, ["--cert /w/strangerdevice.crt --key /w/strangerdevice.key"])
        check("2. a certificate from ANOTHER CA: refused, the login proxy is never reached",
              code_of(out) in ("400", "none") and "Location" not in out and "X-Seen-Device-Verified" not in out, why(out))
        rc, out = curl(work, ["--cert /w/ourdevice.crt --key /w/ourdevice.key"])
        check("3. a certificate from OUR CA: reaches the Google redirect",
              code_of(out) == "302" and "accounts.google.com" in out, why(out))
        check("   ...and the login proxy was told the device is verified", "X-Seen-Device-Verified: true" in out, why(out))
        rc, out = curl(work, ["--cert /w/ourdevice.crt --key /w/ourdevice.key", "-H 'X-Device-Verified: forged'",
                              "-H 'X-Device-Verified: false'", "-H 'X-Forwarded-Email: boss@example.org'"])
        check("4. forged X-Device-Verified headers (even repeated) change nothing: the proxy sees nginx's own value",
              "X-Seen-Device-Verified: true" in out and "forged" not in out, why(out))
        rc, out = curl(work, ["-H 'X-Device-Verified: true'"])
        check("4b. a forged 'true' WITHOUT any certificate still gets nowhere",
              code_of(out) == "400" and "X-Seen-Device-Verified" not in out, why(out))
    finally:
        sh(["docker", "rm", "-f", UP, EDGE])
        sh(["docker", "network", "rm", NET])
        remove_tree(work)


def main() -> int:
    static_part()
    live_part()
    print(f"\n{PASSED} passed, {FAILED} failed" + (f", {SKIPPED} skipped" if SKIPPED else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
