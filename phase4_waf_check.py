"""Proves the web application firewall in front of the candidate portal blocks real attacks and lets
normal traffic through. Run with the stack up (docker compose up -d):

    python phase4_waf_check.py

It talks to the candidate door, https://localhost:8444 by default, with harmless probe requests only. Nothing is stored.

To test the LIVE address instead (Tailscale Funnel), give its URL. The real certificate is then checked too:

    python phase4_waf_check.py --base-url https://<device>.<tailnet>.ts.net

(Run that from another network, or with Tailscale DNS off, so the request really crosses the public internet.)
Attacks must come back 403 (only the firewall ever answers 403: the portal never does).
Normal requests must reach the portal (404/401/400 answers from the portal itself)."""
from __future__ import annotations

import argparse
import secrets
import sys
import time
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)   # the local mkcert certificate is not in Python's trust store
BASE = "https://localhost:8444"
LOCAL = True                                                         # set from --base-url: local door or a public address
VERIFY = False                                                       # local mkcert certificate: not trusted by Python. A public address is verified.
results: list[tuple[bool, str]] = []
FAKE = secrets.token_urlsafe(32)                                     # looks like a real link token; matches nothing


def send(method: str, path: str, **kw):
    for attempt in (1, 2):
        r = requests.request(method, BASE + path, timeout=15, verify=VERIFY, allow_redirects=False, **kw)
        if r.status_code == 429 and attempt == 1:                      # our own rate limit: wait and retry once
            time.sleep(7)
            continue
        return r


def check(name: str, ok: bool, note: str = "") -> None:
    results.append((ok, name))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"   <- {note}" if (note and not ok) else ""))


def blocked(name: str, method: str, path: str, **kw) -> None:
    r = send(method, path, **kw)
    check(name, r.status_code == 403, f"got HTTP {r.status_code} (403 expected)")


def reaches_portal(name: str, method: str, path: str, expect: int, marker: str = "", **kw) -> None:
    r = send(method, path, **kw)
    check(name, r.status_code == expect and marker in r.text, f"got HTTP {r.status_code} (portal answer {expect} expected)")


def main() -> int:
    global BASE, VERIFY, LOCAL
    ap = argparse.ArgumentParser(description="WAF self-check for the candidate door.")
    ap.add_argument("--base-url", default=BASE, help="the candidate door to test (default: %(default)s)")
    ap.add_argument("--cafile", help="extra trusted root certificate (only for testing with a private CA; a Funnel address never needs it)")
    args = ap.parse_args()
    parsed = urlparse(args.base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        print("--base-url must look like https://host (the candidate door is HTTPS only).")
        return 2
    BASE = f"{parsed.scheme}://{parsed.netloc}"
    LOCAL = parsed.hostname in ("localhost", "127.0.0.1")
    VERIFY = False if LOCAL else (args.cafile if args.cafile else True)
    print(f"Testing {BASE}  (certificate {'verified' if VERIFY else 'not verified: local development certificate'})")
    try:
        requests.get(BASE + "/portal/t/ping", timeout=8, verify=VERIFY)
    except requests.exceptions.SSLError as exc:
        print(f"The certificate for {BASE} was not accepted: {exc.__class__.__name__}. For a Funnel address this should not happen.")
        return 2
    except requests.RequestException as exc:
        print(f"Cannot reach {BASE}: {type(exc).__name__}. Is the stack up? (docker compose up -d)  Is Funnel on? (tailscale funnel status)")
        return 2

    print("\n1. Normal traffic must get through to the portal")
    reaches_portal("an unknown link is answered by the portal itself (404 page)", "GET", f"/portal/t/{FAKE}", 404, "cannot find that link")
    reaches_portal("an ordinary form post reaches the portal", "POST", f"/portal/t/{FAKE}/verify", 404, "cannot find that link",
                   data={"code": "123456"})
    reaches_portal("a realistic details form (apostrophes, slashes, commas, a question) is not mistaken for an attack",
                   "POST", "/portal/s/details", 401, "session has ended",
                   data={"csrf_token": "x", "permanent_address": "O'Brien Road, Flat 4/12, Block-B, New Delhi - 110001",
                         "location": "New Delhi", "phone": "9000000001", "email": "a.k.singh@gmail.com",
                         "message": "Can the joining date move to 1 February? I'd need 30 days' notice, please select the earlier option."})
    r = send("GET", "/portal-static/app.css")
    check("the stylesheet is served", r.status_code == 200 and len(r.content) > 1000, f"HTTP {r.status_code}")

    print("\n2. Real attack payloads must be refused (403)")
    blocked("SQL injection in the address (' OR '1'='1)", "GET", f"/portal/t/{FAKE}?id=1' OR '1'='1' --")
    blocked("SQL injection in a posted field (UNION SELECT)", "POST", f"/portal/t/{FAKE}/verify",
            data={"code": "' UNION SELECT username, password FROM users --"})
    blocked("cross-site scripting (<script>)", "GET", f"/portal/t/{FAKE}?q=<script>alert(document.cookie)</script>")
    blocked("path traversal to read /etc/passwd", "GET", f"/portal/t/{FAKE}?file=../../../../etc/passwd")
    blocked("command injection in a posted field (;cat /etc/passwd)", "POST", f"/portal/t/{FAKE}/verify", data={"code": ";cat /etc/passwd"})
    if LOCAL:
        blocked("command injection in the address (;cat /etc/passwd)", "GET", f"/portal/t/{FAKE}?cmd=;cat%20/etc/passwd")
    else:
        print("  note  the query-string version of the command-injection probe is skipped for public addresses: Tailscale's proxy removes\n"
              "        query parameters that contain a semicolon before they reach nginx, so it cannot test the firewall there (the attack\n"
              "        never arrives). The same payload is tested in a posted field above.")
    blocked("Log4Shell-style header (${jndi:ldap://...})", "GET", f"/portal/t/{FAKE}",
            headers={"X-Api-Version": "${jndi:ldap://127.0.0.1:1389/a}"})
    blocked("a known attack-tool User-Agent (sqlmap)", "GET", f"/portal/t/{FAKE}", headers={"User-Agent": "sqlmap/1.7.2#stable (https://sqlmap.org)"})

    failed = [n for ok, n in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    if any(n.startswith(("SQL", "cross", "path", "command", "Log4", "a known")) for n in failed) and not any(n.startswith(("an unknown", "an ordinary", "a realistic")) for n in failed):
        print("\nNormal traffic works but attacks got through: the firewall is probably in DetectionOnly mode.\n"
              "Check WAF_MODE in .env (it should be On), then:  docker compose up -d waf")
    for n in failed:
        print(f"  FAILED: {n}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
