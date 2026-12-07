"""Revoke one device certificate (a lost or stolen laptop) and publish the certificate revocation list (CRL) that nginx reads.

    .venv/bin/python -m scripts.cert_revoke --name ta-laptop-2          (Windows: .\\venv\\Scripts\\python.exe -m scripts.cert_revoke ...)
    .venv/bin/python -m scripts.cert_revoke --rebuild                   (re-sign the list without revoking anything: do this before it expires)
    .venv/bin/python -m scripts.cert_revoke --list                      (show the revoked serial numbers; needs no passphrase)

How it works (plain openssl, the same CA as scripts.cert_manager; nothing about issuing changes):
  * the CA keeps a small database next to its key: certs/ca-private/ca-db/ (index.txt = which serials are revoked)
  * after every revoke the list is re-signed by the CA and written to certs/ca/ca.crl; nginx reads that file (ssl_crl)
  * nginx reads it only when it (re)starts: this tool therefore runs "nginx -s reload" for you (--no-reload to skip it)
  * the list is valid for 180 days (--days). If it EXPIRES, nginx refuses EVERY device: rebuild it (--rebuild) before then.
    scripts.live_verify warns when fewer than 30 days remain.
Revoking is immediate for new connections. It is separate from removing the person's Google account (scripts.staff_manager): do both.
It asks for the CA passphrase (or reads the variable named by --ca-pass-env). The passphrase is never written anywhere."""
from __future__ import annotations

import argparse
import getpass
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from scripts.issue_device_cert import NAME_RE, CertError, _run, find_openssl

ROOT = Path(__file__).resolve().parent.parent
PASS_ENV = "OFFERDESK_CA_PASS_REVOKE"
CRL_DAYS = 180
WARN_DAYS = 30


def _db_dir(root: Path) -> Path:
    return root / "certs" / "ca-private" / "ca-db"


def _conf(tmp: Path, root: Path, days: int) -> Path:
    db = _db_dir(root)
    cnf = tmp / "ca.cnf"
    cnf.write_text(
        "[ca]\ndefault_ca = CA_default\n[CA_default]\n"
        f"dir = {db.as_posix()}\ndatabase = {(db / 'index.txt').as_posix()}\nnew_certs_dir = {(db / 'newcerts').as_posix()}\n"
        f"crlnumber = {(db / 'crlnumber').as_posix()}\ncertificate = {(root / 'certs' / 'ca' / 'ca.crt').as_posix()}\n"
        f"private_key = {(root / 'certs' / 'ca-private' / 'ca.key').as_posix()}\ndefault_md = sha256\ndefault_crl_days = {days}\n"
        "unique_subject = no\npolicy = p\n[p]\ncommonName = supplied\n", encoding="ascii")
    return cnf


def _init_db(root: Path) -> None:
    db = _db_dir(root)
    (db / "newcerts").mkdir(parents=True, exist_ok=True)
    for name, text in (("index.txt", ""), ("index.txt.attr", "unique_subject = no\n"), ("crlnumber", "01\n")):
        if not (db / name).exists():
            (db / name).write_text(text, encoding="ascii", newline="\n")


def _serial_of(openssl: str, crt: Path, env: dict) -> str:
    out = _run(openssl, ["x509", "-in", str(crt), "-noout", "-serial"], env, "reading the certificate's serial number")
    return out.strip().split("=", 1)[-1].upper()


def crl_path(root: Path = ROOT) -> Path:
    return root / "certs" / "ca" / "ca.crl"


def run_ca(root: Path, openssl: str, pass_env: str, args: list[str], days: int = CRL_DAYS) -> str:
    _init_db(root)
    with tempfile.TemporaryDirectory() as t:
        env = dict(os.environ)
        cnf = _conf(Path(t), root, days)
        env["OPENSSL_CONF"] = str(cnf)
        return _run(openssl, ["ca", "-config", str(cnf), "-batch", "-passin", f"env:{pass_env}", *args], env, "the CA step (wrong CA passphrase?)")


def rebuild_crl(root: Path, openssl: str, pass_env: str, days: int = CRL_DAYS) -> Path:
    """Re-sign the list from the database. Writes IN PLACE (same file), never replaces it with a new one."""
    out = crl_path(root)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out.with_suffix(".crl.new")
    run_ca(root, openssl, pass_env, ["-gencrl", "-out", str(tmp_out)], days)
    out.write_bytes(tmp_out.read_bytes())            # same inode when the file exists: a bind mount keeps seeing it
    tmp_out.unlink()
    return out


def revoke(root: Path, name: str, openssl: str, pass_env: str, days: int = CRL_DAYS) -> str:
    if not NAME_RE.match(name or ""):
        raise CertError("the name must be 3-40 characters: letters, digits, dot, dash or underscore")
    crt = root / "certs" / "clients" / f"{name}.crt"
    if not crt.is_file():
        raise CertError(f"no certificate named '{name}' (looked for {crt})")
    with tempfile.TemporaryDirectory() as t:
        env = dict(os.environ)
        env["OPENSSL_CONF"] = str(_conf(Path(t), root, days))
        serial = _serial_of(openssl, crt, env)
    if serial in revoked_serials(root):
        return serial                                  # already revoked: nothing to do (still safe to rebuild)
    run_ca(root, openssl, pass_env, ["-revoke", str(crt)], days)       # adds the certificate to the CA database if it is not there yet, then marks it revoked
    rebuild_crl(root, openssl, pass_env, days)
    return serial


def revoked_serials(root: Path) -> list[str]:
    idx = _db_dir(root) / "index.txt"
    if not idx.is_file():
        return []
    return [parts[3].upper() for parts in (ln.split("\t") for ln in idx.read_text(encoding="ascii").splitlines()) if len(parts) >= 4 and parts[0] == "R"]


def crl_days_left(root: Path, openssl: str) -> int | None:
    p = crl_path(root)
    if not p.is_file():
        return None
    env = dict(os.environ)
    with tempfile.TemporaryDirectory() as t:
        cnf = Path(t) / "o.cnf"
        cnf.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
        env["OPENSSL_CONF"] = str(cnf)
        out = _run(openssl, ["crl", "-in", str(p), "-noout", "-nextupdate"], env, "reading the revocation list")
    m = re.search(r"nextUpdate=(.*)", out)
    if not m:
        return None
    nxt = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (nxt - datetime.now(timezone.utc)).days


def reload_nginx() -> str:
    try:
        r = subprocess.run(["docker", "exec", "offerdesk-nginx", "sh", "-c", "nginx -t && nginx -s reload"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "docker was not available: reload nginx yourself:  docker exec offerdesk-nginx nginx -s reload"
    return "nginx reloaded" if r.returncode == 0 else "nginx was NOT reloaded (" + (r.stderr or r.stdout).strip().splitlines()[-1][:120] + ")"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", help="the certificate to revoke (its file name in certs/clients, without .crt)")
    ap.add_argument("--rebuild", action="store_true", help="re-sign the list without revoking anything")
    ap.add_argument("--list", action="store_true", help="show the revoked serial numbers and when the list expires")
    ap.add_argument("--days", type=int, default=CRL_DAYS, help=f"how long the signed list stays valid (default {CRL_DAYS})")
    ap.add_argument("--no-reload", action="store_true", help="do not run 'nginx -s reload' afterwards")
    ap.add_argument("--ca-pass-env", help="name of an environment variable holding the CA passphrase (default: it asks you)")
    ap.add_argument("--root", default=str(ROOT), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.root)
    openssl = find_openssl()
    if not openssl:
        print("openssl was not found. Install Git for Windows (it includes openssl) or add openssl to the PATH")
        return 1
    if a.list:
        s = revoked_serials(root)
        left = crl_days_left(root, openssl)
        print(f"{len(s)} revoked: {', '.join(s) if s else '(none)'}")
        print("list file:", "missing (run with --rebuild)" if left is None else f"valid for {left} more days")
        return 0
    if not a.name and not a.rebuild:
        ap.error("give --name <certificate>, or --rebuild, or --list")
    pass_env = a.ca_pass_env or PASS_ENV
    if not a.ca_pass_env:
        os.environ[PASS_ENV] = getpass.getpass("CA passphrase: ")
    try:
        if a.name:
            serial = revoke(root, a.name, openssl, pass_env, a.days)
            print(f"Revoked '{a.name}' (serial {serial}); the list was rebuilt: {crl_path(root)}")
        else:
            rebuild_crl(root, openssl, pass_env, a.days)
            print(f"The list was rebuilt: {crl_path(root)}")
    except CertError as exc:
        print(f"Could not do it: {exc}")
        return 1
    finally:
        if not a.ca_pass_env:
            os.environ.pop(PASS_ENV, None)
    print(reload_nginx() if not a.no_reload else "nginx was not reloaded (--no-reload): it keeps the OLD list until you reload it")
    print("Also remove the person's Google account with scripts.staff_manager if they should lose all access.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
