"""Issue a device certificate (.p12) for one more authorised staff device, signed by the Offer Desk device CA.

    .\\venv\\Scripts\\python.exe -m scripts.issue_device_cert --name ta-laptop-2

It asks for the passphrase of the CA private key (certs/ca-private/ca.key) the way openssl normally does. It writes
certs/clients/<name>.p12 (the file to import on the device) and prints the one-time password for it.

What the certificate does and does not do:
  * It proves "this is a device we issued". nginx refuses every visitor without one, before any page is served.
  * It does NOT let anybody in on its own: the person must also sign in with a Google account that is in
    oauth2-proxy/allowed-emails.txt AND in STAFF_TA_EMAILS or STAFF_APPROVER_EMAILS (.env).
  * To cut off a lost device: python -m scripts.cert_revoke --name <device> (nginx then refuses that certificate), and remove its
    owner's Google account from those lists (immediate). Replacing the CA invalidates every device.

Needs openssl: it is found on the PATH, or in Git for Windows (C:\\Program Files\\Git\\usr\\bin\\openssl.exe).
The CA private key is read here and nowhere else: it is never copied or mounted into any container."""
from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
from pathlib import Path

GIT_OPENSSL = [r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe",
               r"C:\Program Files (x86)\Git\usr\bin\openssl.exe"]
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,39}$")
MAX_DAYS = 1095


class CertError(Exception):
    """Safe to print: never contains a password or key."""


def find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    return next((p for p in GIT_OPENSSL if Path(p).is_file()), None)


def _run(openssl: str, args: list[str], env: dict | None = None, what: str = "openssl") -> str:
    try:
        r = subprocess.run([openssl, *args], capture_output=True, text=True, env=env, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CertError(f"could not run openssl ({exc.__class__.__name__})") from None
    if r.returncode != 0:
        tail = (r.stderr or "").strip().splitlines()[-1:] or ["(no message)"]
        raise CertError(f"{what} failed (using {openssl}): {tail[0][:160]}")
    return r.stdout


def issue(name: str, *, ca_cert: Path, ca_key: Path, out_dir: Path, days: int = 365, ca_pass_env: str | None = None,
          keep_pem: bool = False, force: bool = False, openssl: str | None = None) -> dict:
    if not NAME_RE.match(name or ""):
        raise CertError("the name must be 3-40 characters: letters, digits, dot, dash or underscore (it becomes the file name)")
    if not 1 <= days <= MAX_DAYS:
        raise CertError(f"--days must be between 1 and {MAX_DAYS}")
    openssl = openssl or find_openssl()
    if not openssl:
        raise CertError("openssl was not found. Install Git for Windows (it includes openssl) or add openssl to the PATH")
    for label, f in (("CA certificate", ca_cert), ("CA private key", ca_key)):
        if not Path(f).is_file():
            raise CertError(f"{label} not found: {f}")
    out_dir.mkdir(parents=True, exist_ok=True)
    p12_path, crt_path, key_path = out_dir / f"{name}.p12", out_dir / f"{name}.crt", out_dir / f"{name}.key"
    if p12_path.exists() and not force:
        raise CertError(f"{p12_path} already exists (use --force to replace it)")

    env = dict(os.environ)
    p12_password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    env["OFFERDESK_P12_PASS"] = p12_password
    passin = ["-passin", f"env:{ca_pass_env}"] if ca_pass_env else []
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        key, csr, ext, crt = t / "device.key", t / "device.csr", t / "device.ext", t / "device.crt"
        p12_tmp, cnf = t / "device.p12", t / "openssl-offerdesk.cnf"
        # A configuration file of our own, used for EVERY openssl call below. Some openssl.exe builds on Windows have no
        # usable default openssl.cnf ("BIO_new_file: no such file"); this removes any dependence on one.
        cnf.write_text("[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = " + name + "\nO = Offer Desk staff device\n", encoding="ascii")
        env["OPENSSL_CONF"] = str(cnf)
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       "extendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n", encoding="ascii")
        _run(openssl, ["genrsa", "-out", str(key), "3072"], env, "creating the device key")
        _run(openssl, ["req", "-new", "-config", str(cnf), "-key", str(key), "-out", str(csr)], env, "creating the request")
        serial = "0x" + secrets.token_hex(16)                          # random serial: no ca.srl file is written next to the CA
        _run(openssl, ["x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-set_serial", serial,
                       "-days", str(days), "-sha256", "-extfile", str(ext), "-out", str(crt), *passin], env,
             "signing with the CA (wrong CA passphrase?)")
        out = _run(openssl, ["verify", "-CAfile", str(ca_cert), str(crt)], env, "verifying the new certificate")
        if not out.strip().endswith("OK"):
            raise CertError("the new certificate does not verify against the CA certificate")
        _run(openssl, ["pkcs12", "-export", "-inkey", str(key), "-in", str(crt), "-certfile", str(ca_cert), "-name", name,
                       "-out", str(p12_tmp), "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1",
                       "-passout", "env:OFFERDESK_P12_PASS"], env, "creating the .p12 file")     # legacy flags: Windows will not import OpenSSL 3 defaults
        # Everything succeeded: only now do files appear in the output folder (a failed attempt leaves nothing behind).
        shutil.copyfile(p12_tmp, p12_path)
        shutil.copyfile(crt, crt_path)
        if keep_pem:
            shutil.copyfile(key, key_path)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
        else:
            key_path = None
        try:
            os.chmod(p12_path, 0o600)
        except OSError:
            pass
        fp1 = _run(openssl, ["x509", "-in", str(crt_path), "-noout", "-fingerprint", "-sha1"], env).strip().split("=", 1)[-1]
        fp256 = _run(openssl, ["x509", "-in", str(crt_path), "-noout", "-fingerprint", "-sha256"], env).strip().split("=", 1)[-1]
        end = _run(openssl, ["x509", "-in", str(crt_path), "-noout", "-enddate"], env).strip().split("=", 1)[-1]
    return {"name": name, "p12": p12_path, "password": p12_password, "crt": crt_path, "key": key_path,
            "sha1": fp1.replace(":", "").lower(), "sha256": fp256, "not_after": end}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", required=True, help="a short name for the device, e.g. ta-laptop-2 (also the file name)")
    ap.add_argument("--days", type=int, default=365, help="how long the certificate is valid (default 365)")
    ap.add_argument("--ca-cert", default="certs/ca/ca.crt")
    ap.add_argument("--ca-key", default="certs/ca-private/ca.key")
    ap.add_argument("--out", default="certs/clients")
    ap.add_argument("--ca-pass-env", help="name of an environment variable holding the CA key passphrase (default: openssl asks you)")
    ap.add_argument("--pem", action="store_true", help="also keep the PEM private key (only needed for scripts.live_verify)")
    ap.add_argument("--force", action="store_true", help="replace an existing certificate of the same name")
    args = ap.parse_args()
    try:
        r = issue(args.name, ca_cert=Path(args.ca_cert), ca_key=Path(args.ca_key), out_dir=Path(args.out), days=args.days,
                  ca_pass_env=args.ca_pass_env, keep_pem=args.pem, force=args.force)
    except CertError as exc:
        print(f"Could not issue the certificate: {exc}")
        return 1
    print(f"\nDevice certificate created for '{r['name']}'")
    print(f"  Import file : {r['p12']}")
    print(f"  Password    : {r['password']}      (shown ONCE: store it in your password manager; it is not saved anywhere)")
    print(f"  Valid until : {r['not_after']}")
    print(f"  Fingerprint : {r['sha1']}  (SHA-1: this is the value the audit log records for this device)")
    print("\nInstall it on the device:")
    print("  Windows: double-click the .p12, choose 'Current User', enter the password, accept the defaults.")
    print("           or:  certutil -user -importPFX \"" + str(r['p12']) + "\"")
    print("  Then open the dashboard in Chrome: it asks which certificate to use; pick this one.")
    print("\nThe person STILL needs: their Google account in oauth2-proxy/allowed-emails.txt AND in STAFF_TA_EMAILS or")
    print("STAFF_APPROVER_EMAILS (.env), then:  docker compose up -d app oauth2-proxy")
    if r["key"]:
        print(f"\nA PEM private key was kept for testing: {r['key']}   Delete it when you are done. Never share it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
