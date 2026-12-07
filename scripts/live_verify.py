"""Proves, from OUTSIDE, that the live Offer Desk is up AND locked.

    python scripts/live_verify.py --host <device>.<tailnet>.ts.net --client-cert certs/clients/<name>.crt --client-key certs/clients/<name>.key

It needs nothing but Python (standard library only), so it can be copied alone to another computer. For a real outside view run it
from a different network (a phone hotspot), NOT from the laptop that runs Tailscale: from the laptop the name resolves to the
private tailnet address and the traffic never takes the public Funnel path. If you must run it from the laptop, find the public
Funnel address (`nslookup <host> 1.1.1.1`) and pass it with --connect-ip.

What it proves (every line is PASS, FAIL or SKIP; exit code 1 if anything FAILS):
  Staff dashboard (port 8443, raw TCP passthrough, nginx ends the TLS):
    * a real, trusted HTTPS certificate is presented (so the visitor's TLS is going to nginx, not to a terminating proxy);
    * a visitor WITHOUT a device certificate is refused (400 or a closed connection): never a page, never a login screen;
    * a certificate from some OTHER CA is refused; forged identity headers do not help;
    * a valid device certificate reaches oauth2-proxy, which sends the browser to Google with exactly the expected callback URL;
    * forged X-Forwarded-Email / X-Device-Verified / Tailscale-* headers never get past the Google login.
  Candidate portal (port 443):
    * a real HTTPS certificate; the portal answers; the web application firewall refuses attacks (403);
    * nothing else is exposed (no staff pages, no health pages); unusual HTTP methods are refused.
  Closed doors: port 10000 (and any --closed-ports) accepts no connection.
  With --check-config (run on the laptop that runs the stack): .env, compose, nginx and certificate files are what the live set-up needs.
  With --email-to: a real test email is sent through the configured SMTP account (you confirm it arrives)."""
from __future__ import annotations

import argparse
import http.client
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
results: list[tuple[str, str, str]] = []          # (status, name, note)


def record(status: str, name: str, note: str = "") -> bool:
    results.append((status, name, note))
    print(f"  {status:<4}  {name}" + (f"   <- {note}" if note and status not in ("PASS", "INFO") else ""))
    return status == "PASS"


def check(name: str, ok: bool, note: str = "") -> bool:
    return record("PASS" if ok else "FAIL", name, note)


def skip(name: str, why: str) -> None:
    record("SKIP", name, why)


# ---------------------------------------------------------------------------------------------------------------- HTTPS
class Probe:
    """The outcome of one HTTPS request. kind: response | refused | no_answer | unreachable | bad_cert."""

    def __init__(self, kind, status=None, headers=None, body=b"", detail=""):
        self.kind, self.status, self.headers, self.body, self.detail = kind, status, headers or {}, body, detail

    def header(self, name):
        return self.headers.get(name.lower(), "")


class Door:
    def __init__(self, url: str, connect_ip: str | None, cafile: str | None, timeout: float):
        p = urlparse(url)
        if p.scheme != "https" or not p.hostname:
            raise SystemExit(f"{url!r} must look like https://host[:port]")
        self.host, self.port = p.hostname, p.port or 443
        self.connect_ip, self.cafile, self.timeout = connect_ip, cafile, timeout

    @property
    def netloc(self):
        return self.host if self.port == 443 else f"{self.host}:{self.port}"

    def _context(self, cert=None, key=None):
        ctx = ssl.create_default_context(cafile=self.cafile)         # verifies the chain AND the host name
        if cert:
            ctx.load_cert_chain(cert, key)
        return ctx

    def request(self, path="/", method="GET", headers=None, cert=None, key=None, body=None) -> Probe:
        hdrs = {"Host": self.netloc, "User-Agent": "offer-desk-live-verify/1", "Connection": "close"}
        hdrs.update(headers or {})
        try:
            sock = socket.create_connection((self.connect_ip or self.host, self.port), timeout=self.timeout)
        except socket.timeout:
            return Probe("no_answer", detail="the connection attempt timed out")
        except OSError as exc:
            return Probe("unreachable", detail=exc.__class__.__name__)
        try:
            tls = self._context(cert, key).wrap_socket(sock, server_hostname=self.host)
        except ssl.SSLCertVerificationError as exc:
            sock.close()
            return Probe("bad_cert", detail=str(exc.verify_message or exc)[:120])
        except (ssl.SSLError, ConnectionError, OSError) as exc:
            sock.close()
            return Probe("refused", detail=f"TLS handshake failed: {exc.__class__.__name__}")
        try:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.sock = tls
            conn.request(method, path, body=body, headers=hdrs)
            r = conn.getresponse()
            data = r.read(200_000)
            return Probe("response", r.status, {k.lower(): v for k, v in r.getheaders()}, data)
        except socket.timeout:
            return Probe("no_answer", detail="no answer to the request (timed out)")
        except (ssl.SSLError, ConnectionError, http.client.HTTPException, OSError) as exc:
            return Probe("refused", detail=f"connection closed: {exc.__class__.__name__}")
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def certificate_info(self):
        """(days_left, issuer, error) of the certificate this door presents, checked against the trust store."""
        try:
            sock = socket.create_connection((self.connect_ip or self.host, self.port), timeout=self.timeout)
            tls = self._context().wrap_socket(sock, server_hostname=self.host)
        except ssl.SSLCertVerificationError as exc:
            return None, "", str(exc.verify_message or exc)[:140]
        except (OSError, ssl.SSLError) as exc:
            return None, "", f"{exc.__class__.__name__}: could not complete a TLS handshake"
        try:
            c = tls.getpeercert()
            issuer = ", ".join("=".join(x) for rdn in c.get("issuer", ()) for x in rdn)
            return (ssl.cert_time_to_seconds(c["notAfter"]) - time.time()) / 86400, issuer, ""
        finally:
            tls.close()


def refused(p: Probe) -> bool:
    """A strict mutual-TLS door answers a stranger with 400 or a dropped connection: never a page of ours."""
    return p.kind == "refused" or (p.kind == "response" and p.status in (400, 495, 496, 497))


def describe(p: Probe) -> str:
    return p.detail if p.kind != "response" else f"HTTP {p.status}"


def follow_to_external(door: Door, cert, key, path="/", headers=None, limit=4):
    """Follow redirects that stay on this door; return (final Probe, the first Location that leaves it or '')."""
    p = door.request(path, headers=headers, cert=cert, key=key)
    for _ in range(limit):
        if p.kind != "response" or p.status not in (301, 302, 303, 307, 308):
            return p, ""
        loc = p.header("location")
        u = urlparse(loc)
        if u.netloc and u.netloc != door.netloc:
            return p, loc
        p = door.request((u.path or "/") + (f"?{u.query}" if u.query else ""), headers=headers, cert=cert, key=key)
    return p, ""


def find_openssl():
    return shutil.which("openssl") or next((x for x in (r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe") if Path(x).is_file()), None)


def throwaway_client_cert(tmp: Path):
    """A client certificate from a CA we do not trust (needs the openssl command; otherwise None)."""
    exe = find_openssl()
    if not exe:
        return None
    key, crt, cnf = tmp / "stranger.key", tmp / "stranger.crt", tmp / "openssl-own.cnf"
    cnf.write_text("[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = not-one-of-our-devices\n", encoding="ascii")   # no dependence on a system openssl.cnf
    env = dict(__import__("os").environ, OPENSSL_CONF=str(cnf))
    r = subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-config", str(cnf), "-keyout", str(key), "-out", str(crt), "-days", "1",
                        "-addext", "extendedKeyUsage=clientAuth"], capture_output=True, text=True, timeout=60, env=env)
    return (str(crt), str(key)) if r.returncode == 0 and crt.is_file() else None


# ---------------------------------------------------------------------------------------------------------------- the checks
FORGED = {"X-Device-Verified": "true", "X-Forwarded-Email": "forged.staff@example.com", "X-Auth-Request-Email": "forged.staff@example.com",
          "X-Forwarded-User": "forged.staff", "Authorization": "Bearer forged", "Tailscale-User-Login": "forged.staff@example.com",
          "Tailscale-Funnel-Request": "?1"}


def staff_checks(door: Door, cert, key, expected_redirect: str, tmp: Path,
                 require_device_cert: bool = False, require_staff_login: bool = False) -> None:
    if require_device_cert and require_staff_login:
        mode_label = "strict mutual TLS + Google login"
    elif require_staff_login:
        mode_label = "Google login (device cert sidelined)"
    elif require_device_cert:
        mode_label = "strict mutual TLS (Google login sidelined)"
    else:
        mode_label = "open demo mode (device cert & Google login sidelined)"
    print(f"\nStaff dashboard  {door.netloc}  ({mode_label})")
    days, issuer, err = door.certificate_info()
    if err:
        check("a real, trusted HTTPS certificate is presented on this port", False,
              err + "  (is `tailscale funnel --tcp=8443` on, and nginx/live/staff-live.conf in place?)")
        print("  (the other staff checks need a working TLS connection: stopping them here)")
        return
    check(f"a real, trusted HTTPS certificate is presented on this port (issuer: {issuer or 'unknown'}, {days:.0f} days left)", days > 0, "expired")
    check("the certificate has more than 14 days left (renew with `tailscale cert`, then restart nginx)", days > 14, f"{days:.0f} days")

    if require_device_cert:
        p = door.request("/")
        check("a visitor WITHOUT a device certificate is refused (400 or a closed connection)", refused(p), f"got {describe(p)}: a stranger must never get a page")
        p = door.request("/", headers=FORGED)
        check("...and forged identity headers do not change that", refused(p), f"got {describe(p)}")
        p = door.request("/oauth2/start")
        check("...the sign-in address is refused too (no way to start a login without a device certificate)", refused(p), f"got {describe(p)}")
        p = door.request("/static/desk.css")
        check("...so is a static file", refused(p), f"got {describe(p)}")
        stranger = throwaway_client_cert(tmp)
        if stranger:
            p = door.request("/", cert=stranger[0], key=stranger[1])
            check("a certificate from some OTHER CA is refused", refused(p), f"got {describe(p)}")
        else:
            skip("a certificate from some OTHER CA is refused", "openssl was not found on this computer")

        if not cert:
            for n in ("a valid device certificate is sent to Google to sign in, with exactly the expected callback URL",
                      "forged identity headers (with a valid certificate) never get past the Google login",
                      "oauth2-proxy says 'not signed in' to a visitor with no login cookie",
                      "an unauthenticated POST never reaches the dashboard"):
                skip(n, "give --client-cert and --client-key (a PEM pair: issue one with --pem)")
            return
    else:
        record("INFO", "device-certificate mTLS checks skipped (--no-require-device-cert was given: a sidelined private demo)")

    if require_staff_login:
        p, google = follow_to_external(door, cert, key)
        if not google:
            check("visitor is sent to Google to sign in", False, f"got {describe(p)} instead of a redirect to Google")
        else:
            g = urlparse(google)
            q = parse_qs(g.query)
            check("visitor is sent to Google to sign in (accounts.google.com)", g.netloc == "accounts.google.com", g.netloc)
            got = (q.get("redirect_uri") or [""])[0]
            check(f"the callback URL is exactly {expected_redirect}", got == expected_redirect,
                  f"Google would send people back to {got!r}. Fix OAUTH2_PROXY_REDIRECT_URL in .env and add the same URL in Google Cloud Console")
            check("a Google client id is present in the sign-in request", bool((q.get("client_id") or [""])[0]))
        p, google = follow_to_external(door, cert, key, headers=FORGED)
        check("forged identity headers never get past the Google login",
              bool(google) and urlparse(google).netloc == "accounts.google.com" and not (p.kind == "response" and p.status == 200), describe(p))
        p = door.request("/oauth2/auth", cert=cert, key=key)
        check("oauth2-proxy says 'not signed in' (401) to a visitor with no login cookie", p.kind == "response" and p.status == 401, describe(p))
        p = door.request("/cases/new", method="POST", cert=cert, key=key, body=b"x=1", headers={"Content-Type": "application/x-www-form-urlencoded", **FORGED})
        check("an unauthenticated POST never reaches the dashboard", p.kind == "response" and p.status != 200 and b"Offer Desk" not in p.body, describe(p))
    else:
        record("INFO", "Google login (oauth2-proxy) checks skipped (sidelined; the default expects it ON, so use --no-require-staff-login only for an open demo)")
        p = door.request("/", cert=cert, key=key)
        check("staff dashboard opens directly when oauth2-proxy is sidelined", p.kind == "response" and p.status == 200 and b"Offer Desk" in p.body, describe(p))
        p = door.request("/", cert=cert, key=key, headers=FORGED)
        check("forged email headers are stripped by nginx and ignored",
              p.kind == "response" and p.status == 200 and b"forged.staff@example.com" not in p.body, describe(p))
        p = door.request("/cases/new", method="POST", cert=cert, key=key, body=b"x=1", headers={"Content-Type": "application/x-www-form-urlencoded", **FORGED})
        check("a POST without a valid CSRF token is still refused (400)", p.kind == "response" and p.status == 400, describe(p))


def portal_checks(door: Door, run_waf_script: bool) -> None:
    print(f"\nCandidate portal  {door.netloc}  (public HTTPS + web application firewall)")
    days, issuer, err = door.certificate_info()
    if err:
        check("a real, trusted HTTPS certificate is presented", False, err + "  (is `tailscale funnel --https=443` on?)")
        return
    check(f"a real, trusted HTTPS certificate is presented (issuer: {issuer or 'unknown'}, {days:.0f} days left)", days > 0)
    p = door.request("/portal/t/verify-probe-" + "x" * 30)
    check("the portal itself answers an unknown link (the 404 page)", p.kind == "response" and p.status == 404 and b"cannot find that link" in p.body, describe(p))
    for label, path, hdrs in (("SQL injection in the address", "/portal/t/probe?id=1'%20OR%20'1'='1'%20--", {}),
                              ("cross-site scripting", "/portal/t/probe?q=<script>alert(1)</script>", {}),
                              ("path traversal", "/portal/t/probe?file=../../../../etc/passwd", {}),
                              ("an attack-tool User-Agent", "/portal/t/probe", {"User-Agent": "sqlmap/1.7.2#stable (https://sqlmap.org)"})):
        p = door.request(path, headers=hdrs)
        check(f"the firewall refuses: {label} (403)", p.kind == "response" and p.status == 403, describe(p))
    for path in ("/", "/oauth2/start", "/cases/new", "/healthz", "/static/desk.css"):
        p = door.request(path)
        check(f"nothing else is exposed on this door: {path} -> 404", p.kind == "response" and p.status == 404, describe(p))
    p = door.request("/", headers=FORGED)
    check("forged staff identity headers on this door open nothing", p.kind == "response" and p.status == 404 and b"Offer Desk" not in p.body, describe(p))
    p = door.request("/portal/t/probe", method="PUT", body=b"x")
    check("unusual HTTP methods are refused (405)", p.kind == "response" and p.status == 405, describe(p))
    p = door.request("/portal/t/probe")
    csp = p.header("content-security-policy")
    check("the portal sends a strict Content-Security-Policy and no-store", "default-src" in csp and "no-store" in p.header("cache-control").lower(),
          f"CSP={bool(csp)} cache-control={p.header('cache-control')!r}")
    if run_waf_script and (ROOT / "phase4_waf_check.py").is_file():
        cmd = [sys.executable, str(ROOT / "phase4_waf_check.py"), "--base-url", f"https://{door.netloc}"]
        if door.cafile:
            cmd += ["--cafile", door.cafile]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        last = (r.stdout.strip().splitlines() or [""])[-1] if r.returncode == 0 else " | ".join(l.strip() for l in r.stdout.splitlines() if "FAIL" in l)[:200]
        check("the full firewall self-check (phase4_waf_check.py) passes against this address", r.returncode == 0, last or r.stderr[-200:])
    elif run_waf_script:
        skip("the full firewall self-check (phase4_waf_check.py)", "phase4_waf_check.py is not next to this script")


def port_answers(host: str, connect_ip: str | None, port: int, cafile: str | None, timeout: float) -> tuple[bool, str]:
    """(True, how) if a SERVICE answers on this port. A bare TCP connection is not enough: Tailscale's Funnel relay listens on
    its allowed ports (443, 8443, 10000) for every customer and may accept a connection, then drop it when it finds nothing
    configured for this name. So after connecting we try a TLS handshake and a plain HTTP request; only a real answer counts."""
    t = min(timeout, 8)
    try:
        sock = socket.create_connection((connect_ip or host, port), timeout=t)
    except (socket.timeout, OSError):
        return False, "nothing accepted the connection"
    try:
        sock.settimeout(t)
        try:
            ctx = ssl.create_default_context(cafile=cafile)
            ctx.check_hostname = False                    # we only ask "does something speak TLS here?"; trust is judged elsewhere
            ctx.verify_mode = ssl.CERT_NONE
            tls = ctx.wrap_socket(sock, server_hostname=host)
            tls.close()
            return True, "a TLS service answered the handshake"
        except (ssl.SSLError, OSError):
            pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
    try:                                                  # not TLS: does a plain HTTP server answer?
        s2 = socket.create_connection((connect_ip or host, port), timeout=t)
        s2.settimeout(t)
        s2.sendall(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        data = s2.recv(4096)
        s2.close()
        if data.startswith(b"HTTP/"):
            head = data.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
            lines = head.split("\r\n")
            status = lines[0][:60]
            hdrs = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
            code = status.split(" ")[1] if len(status.split(" ")) > 1 else ""
            loc = hdrs.get("location", "")
            if code in ("301", "302", "307", "308") and loc.lower().startswith(f"https://{host.lower()}"):
                return False, f"it only redirects to HTTPS ({status}; Location {loc[:60]}): the relay's own upgrade, nothing of yours serves here"
            return True, f"a plain HTTP server answered: {status}" + (f", Server: {hdrs['server'][:40]}" if "server" in hdrs else "") + (f", Location: {loc[:60]}" if loc else "")
    except (socket.timeout, OSError):
        pass
    return False, "the connection was accepted (by the relay) but nothing answered"


def closed_port_checks(host: str, connect_ip: str | None, ports: list[int], timeout: float, cafile: str | None = None) -> None:
    print(f"\nClosed doors  {host}")
    for port in ports:
        answers, how = port_answers(host, connect_ip, port, cafile, timeout)
        check(f"port {port} has nothing answering on it", not answers, how)


# ---------------------------------------------------------------------------------------------------------------- local config
def read_env(path: Path) -> dict:
    out = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def config_checks(host: str | None, env_path: Path, expected_redirect: str | None) -> None:
    print(f"\nLocal configuration  ({env_path})")
    env = read_env(env_path)
    if not env:
        check("the .env file exists and has settings", False, f"{env_path} not found or empty")
        return
    placeholder = lambda v: (not v) or v.lower().startswith(("replace", "change", "your-", "xxx"))
    pb = env.get("PORTAL_BASE_URL", "")
    u = urlparse(pb)
    check("PORTAL_BASE_URL is the live https address: https, no port, no trailing slash, not localhost (candidate links use it)",
          u.scheme == "https" and bool(u.hostname) and u.hostname not in ("localhost", "127.0.0.1") and not u.port and not pb.endswith("/")
          and (host is None or u.hostname == host), f"is {pb!r}")
    origin = env.get("STAFF_PUBLIC_ORIGIN", "")
    want_origin = f"https://{host}:8443" if host else None
    check("STAFF_PUBLIC_ORIGIN includes the live staff address (https://<host>:8443)",
          (want_origin in [o.strip().rstrip('/') for o in origin.split(",")]) if want_origin else origin.startswith("https://"), f"is {origin!r}")
    redir = env.get("OAUTH2_PROXY_REDIRECT_URL", "")
    check("OAUTH2_PROXY_REDIRECT_URL is the live callback", redir == (expected_redirect or redir) and redir.startswith("https://") and redir.endswith("/oauth2/callback"), f"is {redir!r}")
    check("email is real SMTP (MAIL_MODE=smtp with SMTP_USER and an app password set)",
          env.get("MAIL_MODE", "").lower() == "smtp" and not placeholder(env.get("SMTP_USER", "")) and not placeholder(env.get("SMTP_APP_PASSWORD", "")), f"MAIL_MODE={env.get('MAIL_MODE', '')!r}")
    require_cert = env.get("REQUIRE_DEVICE_CERT", "true").strip().lower() in ("1", "true", "yes", "on")      # unset = ON (fail-secure)
    require_login = env.get("REQUIRE_STAFF_LOGIN", "true").strip().lower() in ("1", "true", "yes", "on")
    record("INFO", f"REQUIRE_DEVICE_CERT is {'ON (strict mTLS)' if require_cert else 'OFF (device-certificate check sidelined)'}")
    record("INFO", f"REQUIRE_STAFF_LOGIN is {'ON (Google login via oauth2-proxy)' if require_login else 'OFF (oauth2-proxy sidelined)'}")
    ta = {e.strip().lower() for e in re.split(r"[,;\s]+", env.get("STAFF_TA_EMAILS", "")) if e.strip()}
    ap = {e.strip().lower() for e in re.split(r"[,;\s]+", env.get("STAFF_APPROVER_EMAILS", "")) if e.strip()}
    check("STAFF_TA_EMAILS and STAFF_APPROVER_EMAILS are set and share no account (separation of duties)", bool(ta) and bool(ap) and not (ta & ap), f"TA={len(ta)} approver={len(ap)} shared={sorted(ta & ap)}")
    allow_file = ROOT / "oauth2-proxy" / "allowed-emails.txt"
    allowed = {l.strip().lower() for l in allow_file.read_text(encoding="utf-8-sig").splitlines() if l.strip() and not l.startswith("#")} if allow_file.is_file() else set()
    missing = sorted((ta | ap) - allowed)
    if require_login:
        check("every TA and approver account is in oauth2-proxy/allowed-emails.txt (otherwise Google login refuses them)", allow_file.is_file() and not missing, f"missing: {missing}" if missing else "file not found")
    elif missing:
        record("INFO", f"oauth2-proxy sidelined; note these STAFF_* emails are not in allowed-emails.txt yet: {missing}")
    extra = sorted(allowed - (ta | ap))
    if extra:
        record("INFO", f"in allowed-emails.txt but in neither staff list (they can sign in to Google but the app will refuse them): {extra}")
    seal_cfg = (ROOT / "vault" / "config" / "vault.hcl").read_text(encoding="utf-8") if (ROOT / "vault" / "config" / "vault.hcl").is_file() else ""
    static_seal = re.search(r'^\s*seal\s+"static"\s*\{', seal_cfg, re.M) is not None
    if static_seal:
        check("Vault auto-unseals with the static seal: the root token is set (run scripts.vault_bootstrap once) and NO unseal key sits in .env",
              not placeholder(env.get("VAULT_DEV_ROOT_TOKEN", "")) and placeholder(env.get("VAULT_UNSEAL_KEY", "")))
        check("the auto-unseal key file exists (secrets/seal/unseal.key; Azure: the vTPM tmpfs file) or SEAL_KEY_DIR points elsewhere",
              (ROOT / "secrets" / "seal" / "unseal.key").is_file() or bool(env.get("SEAL_KEY_DIR")), "create it once: python -m scripts.gen_seal_key")
    else:
        check("Vault is persistent with auto-unseal: VAULT_UNSEAL_KEY and the root token are set (run scripts.vault_bootstrap once)",
              not placeholder(env.get("VAULT_UNSEAL_KEY", "")) and not placeholder(env.get("VAULT_DEV_ROOT_TOKEN", "")))
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8") if (ROOT / "docker-compose.yml").is_file() else ""
    check("docker-compose runs Vault from a config file with storage (not dev mode)", "vault.hcl" in compose and "-dev" not in re.sub(r"#.*", "", compose))
    nginx_dir = ROOT / "nginx"
    texts = {p: p.read_text(encoding="utf-8") for p in nginx_dir.rglob("*") if p.is_file() and p.suffix in (".conf", ".example")} if nginx_dir.is_dir() else {}
    stripped = {p: re.sub(r"#.*", "", t) for p, t in texts.items()}
    access = next((t for p, t in stripped.items() if p.name == "staff-access.conf"), "")        # generated by scripts.staff_access
    snippet = next((t for p, t in stripped.items() if p.name == "staff-common.conf"), "") + "\n" + access
    from scripts.staff_access import parse_state
    g_mtls, g_login = parse_state(access)
    check("nginx: the generated staff-access.conf is in step with .env (device certificate and login switches)",
          g_mtls is require_cert and g_login is require_login,
          f"file: mtls={g_mtls} login={g_login}; .env: mtls={require_cert} login={require_login}. Fix with: python -m scripts.staff_access mtls on|off / login on|off")
    main = next((t for p, t in stripped.items() if p.name == "nginx.conf"), "")
    if require_cert:
        check("nginx: the staff door requires a device certificate (ssl_verify_client on)", re.search(r"ssl_verify_client\s+on\s*;", snippet) is not None)
        check("nginx: the device CA is named (ssl_client_certificate) and docker-compose mounts certs/ca/ca.crt into nginx",
              re.search(r"ssl_client_certificate\s+/etc/nginx/certs/ca/ca\.crt\s*;", snippet) is not None
              and any(re.match(r"-\s+\./certs/ca(/ca\.crt)?:/etc/nginx/certs/ca(/ca\.crt)?:ro", l.strip()) for l in compose.splitlines() if not l.strip().startswith("#")))
        check("nginx: revoked devices are refused (ssl_crl names the list, and the folder holding it is mounted)",
              re.search(r"ssl_crl\s+/etc/nginx/certs/ca/ca\.crl\s*;", snippet) is not None
              and any(re.match(r"-\s+\./certs/ca:/etc/nginx/certs/ca:ro", l.strip()) for l in compose.splitlines() if not l.strip().startswith("#")))
        check("nginx: nowhere is client-certificate checking made optional or switched off",
              not any(re.search(r"ssl_verify_client\s+(optional|optional_no_ca|off)\b", t) for t in stripped.values()))
    else:
        check("nginx: device-certificate mTLS is sidelined (not set to optional)",
              not any(re.search(r"ssl_verify_client\s+(optional|optional_no_ca)\b", t) for t in stripped.values()))
    check("nginx: the device-verified header comes from nginx (X-Device-Verified $device_verified) and defaults to false",
          re.search(r"X-Device-Verified\s+\$device_verified", snippet) is not None
          and re.search(r"map\s+\$ssl_client_verify\s+\$device_verified\s*\{[^}]*default\s+\"false\"", main) is not None)
    check("nginx: forged identity headers are stripped (X-Forwarded-Email, X-Auth-Request-Email, Authorization, Tailscale-*)",
          all(re.search(rf'proxy_set_header\s+{h}\s+""', snippet) for h in ("X-Forwarded-Email", "X-Auth-Request-Email", "Authorization", "Tailscale-User-Login")))
    if require_login:
        check("nginx: the staff door routes through oauth2-proxy (looked up again every few seconds, so a recreated container never causes a 502)",
              re.search(r"set\s+\$staff_upstream\s+oauth2-proxy:4180\s*;", snippet) is not None
              and re.search(r"proxy_pass\s+http://\$staff_upstream\s*;", snippet) is not None
              and re.search(r"resolver\s+127\.0\.0\.11", snippet) is not None)
    else:
        check("nginx: oauth2-proxy is sidelined (routes directly to app:5000)", re.search(r"set\s+\$staff_upstream\s+app:5000\s*;", snippet) is not None
              and re.search(r"proxy_pass\s+http://\$staff_upstream\s*;", snippet) is not None)
    live = nginx_dir / "live" / "staff-live.conf"
    check("nginx: the live staff door is switched on (nginx/live/staff-live.conf exists) and uses the shared strict settings",
          live.is_file() and "staff-common.conf" in live.read_text(encoding="utf-8"))
    check("nginx: the local staff door uses the same strict settings", "include /etc/nginx/snippets/staff-common.conf" in main)
    crt, keyf = ROOT / "certs" / "tailscale" / "live.crt", ROOT / "certs" / "tailscale" / "live.key"
    check("the Tailscale certificate and key are in certs/tailscale/ (tailscale cert ...)", crt.is_file() and keyf.is_file())
    if require_cert:
        check("the device CA certificate is in place (certs/ca/ca.crt)", (ROOT / "certs" / "ca" / "ca.crt").is_file())
        crl_file = ROOT / "certs" / "ca" / "ca.crl"
        check("the revocation list exists (certs/ca/ca.crl): without it nginx will not start", crl_file.is_file(),
              "create it once:  python -m scripts.cert_revoke --rebuild")
        if crl_file.is_file() and find_openssl():
            from scripts.cert_revoke import WARN_DAYS, crl_days_left
            left = crl_days_left(ROOT, find_openssl())
            check(f"the revocation list is valid for more than {WARN_DAYS} more days (an expired list locks EVERY device out)",
                  left is not None and left > WARN_DAYS, "rebuild it:  python -m scripts.cert_revoke --rebuild")
    exe = find_openssl()
    if crt.is_file() and exe:
        r = subprocess.run([exe, "x509", "-in", str(crt), "-noout", "-checkend", str(14 * 86400), "-ext", "subjectAltName"], capture_output=True, text=True)
        check("the Tailscale certificate is valid for more than 14 more days", "will not expire" in r.stdout.lower(), "renew it: see LIVE_DEMO_RUNBOOK.md")
        if host:
            check("the Tailscale certificate is for this host name", host.lower() in r.stdout.lower(), "its names: " + " ".join(r.stdout.split("DNS:")[1:])[:80])


def email_check(to: str, env_path: Path) -> None:
    print(f"\nEmail  (a real test message to {to})")
    sys.path.insert(0, str(ROOT))
    try:
        from core.config import load_settings
        from core.mailer import send_email
    except Exception as exc:                                                    # pragma: no cover
        skip("send a real test email", f"cannot load the project code here ({exc.__class__.__name__}); run this from the project folder")
        return
    s = load_settings(env_path)
    if getattr(s, "mail_mode", "console") != "smtp":
        check("MAIL_MODE is smtp (otherwise emails are only printed to the screen)", False, f"MAIL_MODE={getattr(s, 'mail_mode', '?')!r}")
        return
    try:
        send_email(s, to=to, subject="Offer Desk live test", from_name="Offer Desk live test",
                   body=f"This is a test message from the live Offer Desk.\nCandidate links will be built like this:\n{s.portal_base_url}/portal/t/EXAMPLE\n"
                        "If you can read this, real email delivery works. It is safe to delete.")
    except Exception as exc:
        check("the SMTP account accepted a test message", False, f"{exc.__class__.__name__}: check SMTP_USER and the Gmail app password")
        return
    check("the SMTP account accepted a test message (now check the inbox, and the spam folder, to confirm it arrives)", True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", help="the Funnel name, e.g. mydevice.tail1234.ts.net (portal on 443, staff on 8443)")
    ap.add_argument("--portal-url", help="override: the candidate door, e.g. https://host")
    ap.add_argument("--staff-url", help="override: the staff door, e.g. https://host:8443")
    ap.add_argument("--client-cert", help="PEM certificate of a valid device (from scripts.issue_device_cert --pem)")
    ap.add_argument("--client-key", help="PEM private key for --client-cert")
    ap.add_argument("--require-device-cert", action=argparse.BooleanOptionalAction, default=True, help="expect strict mTLS device-certificate enforcement on the staff door (default); use --no-require-device-cert only for a sidelined private demo")
    ap.add_argument("--require-staff-login", action=argparse.BooleanOptionalAction, default=True, help="expect Google OAuth (oauth2-proxy) enforcement on the staff door (default); use --no-require-staff-login for a sidelined demo")
    ap.add_argument("--expected-redirect", help="default: https://<host>:8443/oauth2/callback")
    ap.add_argument("--connect-ip", help="connect to this IP address but keep the host name for TLS (to test the public Funnel path from the laptop)")
    ap.add_argument("--cafile", help="extra trusted root certificate. Only for testing with a private CA; not needed for Funnel")
    ap.add_argument("--closed-ports", default="10000,80", help="ports that must accept no connection (default: %(default)s)")
    ap.add_argument("--skip-waf-script", action="store_true", help="skip the full phase4_waf_check.py run")
    ap.add_argument("--check-config", action="store_true", help="also check the local .env, compose, nginx and certificate files")
    ap.add_argument("--config-only", action="store_true", help="ONLY the local configuration checks (no network): a pre-flight before Funnel is switched on")
    ap.add_argument("--env-file", default=str(ROOT / ".env"))
    ap.add_argument("--email-to", help="send a real test email to this address")
    ap.add_argument("--timeout", type=float, default=15)
    args = ap.parse_args()
    if args.config_only:
        args.check_config = True
    if not (args.host or args.portal_url or args.staff_url) and not args.check_config and not args.email_to:
        ap.error("give --host (or --portal-url / --staff-url), and/or --check-config, and/or --email-to")
    if bool(args.client_cert) != bool(args.client_key):
        ap.error("--client-cert and --client-key go together")
    host = args.host
    portal_url = args.portal_url or (f"https://{host}" if host else None)
    staff_url = args.staff_url or (f"https://{host}:8443" if host else None)
    expected = args.expected_redirect or (f"https://{host}:8443/oauth2/callback" if host else (staff_url.rstrip("/") + "/oauth2/callback" if staff_url else None))
    with tempfile.TemporaryDirectory() as tmp:
        if args.config_only:
            staff_url = portal_url = None
            host = args.host
        if staff_url:
            staff_checks(Door(staff_url, args.connect_ip, args.cafile, args.timeout), args.client_cert, args.client_key, expected, Path(tmp),
                         require_device_cert=args.require_device_cert or bool(args.client_cert),
                         require_staff_login=args.require_staff_login)
        if portal_url:
            portal_checks(Door(portal_url, args.connect_ip, args.cafile, args.timeout), not args.skip_waf_script)
        if (host or portal_url) and not args.config_only:
            hh = host or urlparse(portal_url).hostname
            ports = [int(x) for x in args.closed_ports.split(",") if x.strip()]
            closed_port_checks(hh, args.connect_ip, ports, args.timeout, args.cafile)
    if args.check_config:
        config_checks(host, Path(args.env_file), expected)
    if args.email_to:
        email_check(args.email_to, Path(args.env_file))
    fails = [n for s, n, _ in results if s == "FAIL"]
    npass = sum(s == "PASS" for s, _, _ in results)
    nskip = sum(s == "SKIP" for s, _, _ in results)
    print(f"\n{npass} passed, {len(fails)} failed, {nskip} skipped")
    for n in fails:
        print(f"  FAILED: {n}")
    if not fails and not nskip:
        print("Everything checked is as it should be.")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
