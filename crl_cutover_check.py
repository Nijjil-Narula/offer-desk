"""Cutover rehearsal: the Azure VM has a CA made by the OLD tooling (deploy/make-certs.sh) and NO revocation state. Does `scripts.cert_revoke --rebuild` work there?

    python crl_cutover_check.py        (needs openssl on the PATH and Docker; throw-away CA, nothing real is touched)

It makes a CA exactly the way deploy/make-certs.sh does (RSA 4096 key encrypted with a passphrase, self-signed ca.crt with CA:TRUE,pathlen:0 and
keyUsage keyCertSign,cRLSign), issues two device certificates with the old tool (scripts.issue_device_cert), checks that certs/ca/ holds ONLY ca.crt and
certs/ca-private/ holds ONLY ca.key (no index, serial or crlnumber), then runs the real command line with a scrubbed environment (no venv, only the
passphrase variable) to create certs/ca/ca.crl. Then a throw-away nginx with the project's real config: both devices are accepted; after revoking one
and reloading, the revoked one is refused and the other still connects. Without the list file nginx refuses to start (that is why the cutover needs it)."""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import mtls_check as M
from scripts.issue_device_cert import find_openssl, issue
from scripts import cert_revoke as cr

ROOT = Path(__file__).resolve().parent
PASSED = FAILED = 0
PW_ENV, PW = "CUTOVER_CA_PASS", "synthetic-ca-passphrase-1"
NET, EDGE, UP = "cutover_net", "cutover_nginx", "oauth2-proxy"


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def cli(root: Path, *args: str) -> subprocess.CompletedProcess:
    """The real command line, with a scrubbed environment: PATH and the passphrase variable only (no venv, no database, no .env)."""
    env = {"PATH": os.environ.get("PATH", ""), PW_ENV: PW}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    return subprocess.run([sys.executable, "-m", "scripts.cert_revoke", "--root", str(root), "--ca-pass-env", PW_ENV, "--no-reload", *args],
                          capture_output=True, text=True, cwd=ROOT, env=env)


def stdlib_only() -> None:
    print("1. What the tool needs")
    std = set(sys.stdlib_module_names)
    bad = []
    for f in ("scripts/cert_revoke.py", "scripts/issue_device_cert.py"):
        for node in ast.walk(ast.parse((ROOT / f).read_text(encoding="utf-8"))):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) and node.level == 0 else []
            bad += [m for m in mods if m.split(".")[0] not in std and m.split(".")[0] != "scripts"]
    check("cert_revoke and issue_device_cert import only the Python standard library (no venv, no database)", not bad, str(bad))
    check("scripts/__init__.py is empty (importing the package pulls nothing in)", (ROOT / "scripts" / "__init__.py").read_text(encoding="utf-8").strip() == "")


def main() -> int:
    openssl = find_openssl()
    if not openssl or subprocess.run(["docker", "version"], capture_output=True).returncode != 0:
        print("SKIP  needs openssl and Docker")
        return 0
    stdlib_only()
    print("\n2. A CA made the old way (deploy/make-certs.sh), no revocation state")
    work = Path(tempfile.mkdtemp(prefix="cutover-"))
    try:
        env = {**os.environ, PW_ENV: PW}
        os.environ[PW_ENV] = PW           # issue() reads the passphrase from the environment, like the real tool
        (work / "certs/ca").mkdir(parents=True)
        (work / "certs/ca-private").mkdir()
        (work / "certs/clients").mkdir()
        for args in (["genrsa", "-aes256", "-passout", f"env:{PW_ENV}", "-out", "certs/ca-private/ca.key", "4096"],
                     ["req", "-x509", "-new", "-sha256", "-days", "1825", "-key", "certs/ca-private/ca.key", "-passin", f"env:{PW_ENV}",
                      "-subj", "/O=TCF Offer Desk/CN=TCF Offer Desk Device CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash", "-out", "certs/ca/ca.crt"]):
            r = subprocess.run([openssl, *args], capture_output=True, text=True, cwd=work, env=env)
            assert r.returncode == 0, r.stderr[-200:]
        for n in ("device-old-1", "device-old-2"):
            issue(n, ca_cert=work / "certs/ca/ca.crt", ca_key=work / "certs/ca-private/ca.key", out_dir=work / "certs/clients", days=365, ca_pass_env=PW_ENV, keep_pem=True)
        check("certs/ca/ holds only ca.crt and certs/ca-private/ holds only ca.key (no index, serial or crlnumber)",
              sorted(p.name for p in (work / "certs/ca").iterdir()) == ["ca.crt"] and sorted(p.name for p in (work / "certs/ca-private").iterdir()) == ["ca.key"])
        check("two device certificates were issued by the old tool", len(list((work / "certs/clients").glob("*.crt"))) >= 2)

        print("\n3. python -m scripts.cert_revoke --rebuild on that state (scrubbed environment)")
        r = cli(work, "--rebuild")
        check("--rebuild succeeds and says where the list is", r.returncode == 0 and "ca.crl" in r.stdout, (r.stdout + r.stderr)[-200:])
        crl = work / "certs/ca/ca.crl"
        check("certs/ca/ca.crl exists", crl.is_file() and crl.stat().st_size > 0)
        check("the state it needs was created under certs/ca-private/ca-db (index.txt, crlnumber)",
              (work / "certs/ca-private/ca-db/index.txt").is_file() and (work / "certs/ca-private/ca-db/crlnumber").is_file())
        left = cr.crl_days_left(work, openssl)
        check("the list is valid for about 180 days", left is not None and 178 <= left <= 180, str(left))
        r = cli(work, "--list")
        check("--list needs no passphrase and reports 0 revoked and the days left", r.returncode == 0 and "0 revoked" in r.stdout and "valid for" in r.stdout, r.stdout[-200:])
        os.environ.pop(PW_ENV, None)
        wrong = subprocess.run([sys.executable, "-m", "scripts.cert_revoke", "--root", str(work), "--ca-pass-env", PW_ENV, "--no-reload", "--rebuild"],
                               capture_output=True, text=True, cwd=ROOT, env={"PATH": os.environ.get("PATH", ""), PW_ENV: "wrong passphrase"})
        os.environ.pop(PW_ENV, None)
        check("a wrong passphrase gives a clear message, exit 1, and does not damage the existing list", wrong.returncode == 1 and "passphrase" in wrong.stdout and crl.stat().st_size > 0, wrong.stdout[-200:])

        print("\n4. A throw-away nginx with the project's real config")
        key = subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", "s.key", "-out", "s.crt"],
                             capture_output=True, text=True, cwd=work)
        assert key.returncode == 0, key.stderr[-200:]
        for sub in ("server", "tailscale"):
            (work / "certs" / sub).mkdir(exist_ok=True)
        shutil.copy(work / "s.crt", work / "certs/server/server.pem"); shutil.copy(work / "s.key", work / "certs/server/server-key.pem")
        shutil.copy(work / "s.crt", work / "certs/tailscale/live.crt"); shutil.copy(work / "s.key", work / "certs/tailscale/live.key")
        (work / "live").mkdir()
        (work / "standin.py").write_text(M.STANDIN, encoding="utf-8")
        os.chmod(work, 0o755)
        for p in work.rglob("*"):
            try:
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
            except OSError:
                pass
        M.NET, M.EDGE = NET, EDGE
        M.sh(["docker", "network", "rm", NET]); M.sh(["docker", "network", "create", NET]); M.sh(["docker", "rm", "-f", UP, EDGE])
        assert M.sh(["docker", "run", "-d", "--name", UP, "--network", NET, "--network-alias", UP, "-v", f"{work}/standin.py:/s.py:ro", M.PY_IMG, "python", "/s.py"]).returncode == 0
        vols = ["-v", f"{ROOT}/nginx/nginx.conf:/etc/nginx/nginx.conf:ro", "-v", f"{ROOT}/nginx/snippets:/etc/nginx/snippets:ro",
                "-v", f"{work}/certs/ca:/etc/nginx/certs/ca:ro", "-v", f"{work}/certs/server:/etc/nginx/certs/server:ro",
                "-v", f"{work}/certs/tailscale:/etc/nginx/certs/tailscale:ro", "-v", f"{work}/live:/etc/nginx/live:ro"]
        nginx_args = ["docker", "run", "-d", "--name", EDGE, "--network", NET, *vols, M.NGINX_IMG]
        # without the list file nginx cannot start: the reason the cutover needs --rebuild
        hidden = work / "certs/ca/ca.crl.hidden"
        crl.rename(hidden)
        no_crl = M.sh(["docker", "run", "--rm", "--add-host", "oauth2-proxy:127.0.0.1", "--add-host", "app:127.0.0.1", *vols, M.NGINX_IMG, "nginx", "-t"])
        check("WITHOUT ca.crl nginx -t fails (cannot load CRL): the list must exist before the cutover", no_crl.returncode != 0 and "CRL" in no_crl.stderr, no_crl.stderr[-160:])
        hidden.rename(crl)
        assert M.sh(nginx_args).returncode == 0
        time.sleep(3)
        t = M.sh(["docker", "exec", EDGE, "nginx", "-t"])
        check("WITH the rebuilt list nginx -t passes with the real config", t.returncode == 0, t.stderr[-200:])

        def status(name: str) -> str:
            _, out = M.curl(work, [f"--cert /w/certs/clients/{name}.crt --key /w/certs/clients/{name}.key"])
            return M.code_of(out)

        check("a client certificate issued by the OLD tool is accepted (302 from the login proxy)", status("device-old-1") == "302" and status("device-old-2") == "302")
        r = cli(work, "--name", "device-old-1")
        check("revoking it works on this state (the tool adds it to the new database and re-signs the list)", r.returncode == 0 and "Revoked" in r.stdout, (r.stdout + r.stderr)[-200:])
        rl = M.sh(["docker", "exec", EDGE, "sh", "-c", "nginx -t && nginx -s reload"])
        time.sleep(2)
        check("nginx -t and reload succeed with the new list", rl.returncode == 0, rl.stderr[-160:])
        check("the REVOKED certificate is refused", status("device-old-1") in ("400", "none"))
        check("the other old certificate still connects", status("device-old-2") == "302")
        check("--list shows 1 revoked", "1 revoked" in cli(work, "--list").stdout)
    finally:
        M.sh(["docker", "rm", "-f", UP, EDGE]); M.sh(["docker", "network", "rm", NET])
        M.remove_tree(work)
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
