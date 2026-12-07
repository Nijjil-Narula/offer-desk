"""Device certificate manager: a small web page you start ONLY when you need it.

    .venv/bin/python -m scripts.cert_manager          (Windows: .\\venv\\Scripts\\python.exe -m scripts.cert_manager)

It asks for the CA passphrase once, then prints a one-time link. Open that link in a browser. On the page you can:
  * create a certificate by typing its name; it shows the EXPIRY DATE and the one-time PASSWORD with a Copy button
  * download the .p12 file, or download it and delete it from the server in one step
  * email the .p12 file to the person (the password is NOT in that email)
  * open WhatsApp with the password ready to send (so the file and the password travel by two different channels)
  * see every certificate issued, when each expires, and delete the files from the server

How it protects the CA key:
  * it listens only on the server's private Tailscale address (or 127.0.0.1), never on a public interface
  * the link works once; after that only your browser's session works
  * the CA passphrase lives in memory only, and the tool closes itself after 20 idle minutes (or on "Finish and close")
  * the passphrase and the .p12 passwords are never written to disk or to the audit log
To cut off a lost device: python -m scripts.cert_revoke --name <device> (adds it to the revocation list nginx reads), and remove its owner with scripts.staff_manager."""
from __future__ import annotations

import argparse
import getpass
import hmac
import ipaddress
import os
import re
import secrets
import smtplib
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from flask import Flask, Response, abort, redirect, render_template_string, request

from core.config import load_settings
from core.mailer import MailError, build_message
from core.staff import RoleConfigError, _parse
from scripts.issue_device_cert import MAX_DAYS, NAME_RE, CertError, find_openssl, issue
from scripts.vault_bootstrap import ROOT

DEFAULT_PORT = 8765
PASS_ENV = "OFFERDESK_CA_PASS_UI"


class ToolError(Exception):
    pass


def same(a: str, b: str) -> bool:
    """Constant-time comparison that cannot crash on odd input (cookies and form fields are attacker-controlled)."""
    return hmac.compare_digest((a or "").encode("utf-8", "replace"), (b or "").encode("utf-8", "replace"))


def status_for(days_left: int) -> str:
    return "expired" if days_left < 0 else ("soon" if days_left <= 30 else "ok")


# ---------------------------------------------------------------- helpers that do not need Flask
def pick_bind_address(explicit: str | None = None) -> str:
    """Only loopback or the Tailscale range (100.64.0.0/10). Never every interface, never a public address."""
    if explicit:
        try:
            ip = ipaddress.ip_address(explicit)
        except ValueError:
            raise ToolError(f"'{explicit}' is not an IP address") from None
        if ip.is_loopback or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10")):
            return explicit
        raise ToolError("for safety this tool listens only on 127.0.0.1 or on the Tailscale address (100.x.y.z), never on a public or 'all interfaces' address")
    try:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=4).stdout.split()
        if out and ipaddress.ip_address(out[0]) in ipaddress.ip_network("100.64.0.0/10"):
            return out[0]
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return "127.0.0.1"


def _openssl_env() -> tuple[dict, tempfile.TemporaryDirectory]:
    tmp = tempfile.TemporaryDirectory()
    cnf = Path(tmp.name) / "o.cnf"
    cnf.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
    env = dict(os.environ)
    env["OPENSSL_CONF"] = str(cnf)
    return env, tmp


def verify_ca_passphrase(ca_key: Path, pass_env: str) -> None:
    openssl = find_openssl()
    if not openssl:
        raise ToolError("openssl was not found")
    if not os.environ.get(pass_env):
        raise ToolError(f"the CA passphrase is empty (environment variable {pass_env})")
    if not ca_key.is_file():
        raise ToolError(f"the CA key was not found: {ca_key}. Create it with deploy/make-certs.sh first.")
    env, tmp = _openssl_env()
    try:
        r = subprocess.run([openssl, "rsa", "-in", str(ca_key), "-passin", f"env:{pass_env}", "-noout"], capture_output=True, text=True, env=env)
    finally:
        tmp.cleanup()
    if r.returncode != 0:
        raise ToolError("that is not the right CA passphrase")


def parse_not_after(text: str) -> datetime:
    return datetime.strptime(text.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def cert_details(crt: Path) -> dict:
    openssl = find_openssl()
    env, tmp = _openssl_env()
    try:
        r = subprocess.run([openssl, "x509", "-in", str(crt), "-noout", "-enddate", "-fingerprint", "-sha1"], capture_output=True, text=True, env=env)
    finally:
        tmp.cleanup()
    if r.returncode != 0:
        raise ToolError(f"could not read {crt.name}")
    end = fp = ""
    for line in r.stdout.splitlines():
        if line.startswith("notAfter="):
            end = line.split("=", 1)[1]
        elif "Fingerprint=" in line:
            fp = line.split("=", 1)[1].replace(":", "").lower()
    expires = parse_not_after(end)
    days = (expires - datetime.now(timezone.utc)).days
    return {"expires": expires, "expires_text": expires.strftime("%d %b %Y"), "days_left": days, "sha1": fp,
            "status": status_for(days)}


def clean_phone(value: str) -> str:
    digits = re.sub(r"[\s\-()+]", "", value or "")
    if not digits:
        return ""
    if not digits.isdigit() or not 8 <= len(digits) <= 15:
        raise ToolError("the WhatsApp number must be 8 to 15 digits including the country code, for example 919876543210")
    return digits


def clean_email(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    try:
        found = _parse(value, "email")
    except RoleConfigError:
        raise ToolError("that is not a valid email address") from None
    if len(found) != 1:
        raise ToolError("give exactly one email address")
    return next(iter(found))


def send_with_attachment(settings, to: str, subject: str, body: str, filename: str, data: bytes) -> str:
    """Same mail settings as the application. Returns 'sent' or 'console' (development mode: printed, not sent)."""
    if settings.mail_mode == "console":
        print(f"\n[MAIL:console] to={to} subject={subject} attachment={filename} ({len(data)} bytes)\n{body}\n", flush=True)
        return "console"
    if not settings.smtp_user or not settings.smtp_password:
        raise MailError("SMTP_USER and SMTP_APP_PASSWORD are not set in .env")
    msg = build_message(from_name="Offer Desk", from_addr=settings.smtp_user, to=to, subject=subject, body=body)
    msg.add_attachment(data, maintype="application", subtype="x-pkcs12", filename=filename)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"the email could not be sent: {exc}") from exc
    return "sent"


# ---------------------------------------------------------------- the tool's state (memory only)
class Manager:
    def __init__(self, root: Path, pass_env: str, settings, *, idle_minutes: float = 20, sender=send_with_attachment, clock=time.monotonic):
        self.root, self.pass_env, self.settings, self.sender, self.clock = Path(root), pass_env, settings, sender, clock
        self.out_dir = self.root / "certs" / "clients"
        self.ca_cert, self.ca_key = self.root / "certs" / "ca" / "ca.crt", self.root / "certs" / "ca-private" / "ca.key"
        self.token, self.token_used = secrets.token_urlsafe(24), False
        self.session_id: str | None = None
        self.csrf: str | None = None
        self.secrets: dict[str, dict] = {}                   # name -> {"password", "email", "phone"}: memory only, never on disk
        self.idle_seconds = idle_minutes * 60
        self.last = clock()
        self.server = None

    def touch(self) -> None:
        self.last = self.clock()

    def idle_expired(self) -> bool:
        return self.clock() - self.last > self.idle_seconds

    def wipe(self) -> None:
        self.secrets.clear()
        self.session_id = self.csrf = None
        os.environ.pop(self.pass_env, None)

    def shutdown(self) -> None:
        self.wipe()
        if self.server is not None:
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    # --- files
    def path(self, name: str, ext: str) -> Path:
        msg = "The name must be 3 to 40 characters: letters, digits, dot, dash or underscore (no spaces, no slashes)."
        if not NAME_RE.match(name or ""):
            raise ToolError(msg)
        p = (self.out_dir / f"{name}.{ext}")
        if p.resolve().parent != self.out_dir.resolve():
            raise ToolError(msg)
        return p

    def listing(self) -> list[dict]:
        rows = []
        if self.out_dir.is_dir():
            for crt in sorted(self.out_dir.glob("*.crt")):
                name = crt.stem
                if not NAME_RE.match(name):
                    continue
                try:
                    d = cert_details(crt)
                except ToolError:
                    continue
                rows.append({"name": name, "has_file": self.path(name, "p12").exists(), **d})
        return sorted(rows, key=lambda r: r["expires"])

    def create(self, name: str, days: int, email: str, phone: str) -> dict:
        if self.path(name, "crt").exists() or self.path(name, "p12").exists():
            raise ToolError(f"'{name}' is already used. Pick another name (for example {name}-2): the earlier certificate stays valid until it expires.")
        if not 1 <= days <= MAX_DAYS:
            raise ToolError(f"validity must be between 1 and {MAX_DAYS} days")
        try:
            r = issue(name, ca_cert=self.ca_cert, ca_key=self.ca_key, out_dir=self.out_dir, days=days, ca_pass_env=self.pass_env)
        except CertError as exc:
            raise ToolError(str(exc)) from exc
        self.secrets[name] = {"password": r["password"], "email": email, "phone": phone}
        return r

    def delete_files(self, name: str) -> None:
        for ext in ("p12", "key"):
            p = self.path(name, ext)
            if p.exists():
                p.unlink()
        self.secrets.pop(name, None)

    def whatsapp_link(self, name: str, expires_text: str) -> str | None:
        s = self.secrets.get(name)
        if not s:
            return None
        text = (f"Offer Desk device certificate: password for {name}\n{s['password']}\n\n"
                f"It opens only the .p12 file that was emailed to you. The certificate expires on {expires_text}. "
                "Delete this message after you have installed the certificate.")
        return f"https://wa.me/{s['phone']}?text={quote(text)}" if s["phone"] else f"https://wa.me/?text={quote(text)}"

    def email_text(self, name: str, expires_text: str) -> tuple[str, str]:
        origin = getattr(self.settings, "staff_public_origin", "")
        body = (f"Hello,\n\nattached is the device certificate for \"{name}\". It lets this computer open the Offer Desk staff dashboard.\n"
                f"It expires on {expires_text}.\n\nThe PASSWORD is not in this email. You will get it separately (for example on WhatsApp or by phone).\n\n"
                "To install it:\n  Windows: double-click the .p12 file, choose \"Current User\", enter the password, accept the defaults.\n"
                "  Mac: double-click the .p12 file, add it to the \"login\" keychain, enter the password.\n\n"
                f"Then open {origin or 'the dashboard address you were given'} in Chrome, choose this certificate when asked, and log in with your Google account.\n\n"
                "If you did not expect this email, do not install the file and tell the administrator.\n")
        return f"Your Offer Desk device certificate ({name})", body


# ---------------------------------------------------------------- the web page
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Device certificates</title><style>
:root{--ink:#0f172a;--mut:#64748b;--line:#e2e8f0;--bg:#f8fafc;--ok:#15803d;--warn:#b45309;--bad:#b91c1c;--acc:#4f46e5}
*{box-sizing:border-box}input[type=hidden]{display:none}body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);background:var(--bg)}
main{max-width:820px;margin:0 auto;padding:20px 16px 60px}h1{font-size:1.6rem;margin:.2em 0}h2{font-size:1.15rem;margin:1.6em 0 .5em}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0}.mut{color:var(--mut)}
label{display:block;font-weight:600;margin:.8em 0 .2em}input[type=text],input[type=email],input[type=number]{width:100%;height:44px;padding:0 12px;border:1px solid #cbd5e1;border-radius:10px;font:inherit}
button,.btn{display:inline-block;background:var(--acc);color:#fff;border:0;border-radius:10px;padding:0 16px;height:44px;line-height:44px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none;margin:4px 6px 4px 0}
button.sec,.btn.sec{background:#fff;color:var(--ink);border:1px solid #cbd5e1}button.danger{background:#fff;color:var(--bad);border:1px solid #fecaca}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);font-size:.95rem}
.ok{color:var(--ok);font-weight:600}.soon{color:var(--warn);font-weight:600}.expired{color:var(--bad);font-weight:600}
code.pw{display:block;font:600 1.25rem ui-monospace,Consolas,monospace;background:#f1f5f9;border-radius:10px;padding:12px;word-break:break-all;user-select:all}
.msg{padding:10px 12px;border-radius:10px;margin:12px 0}.msg.good{background:#dcfce7}.msg.bad{background:#fee2e2}
@media(max-width:560px){th:nth-child(4),td:nth-child(4){display:none}}</style></head><body><main>{% block body %}{% endblock %}</main></body></html>"""

INDEX = PAGE.replace("{% block body %}{% endblock %}", """
<h1>Device certificates</h1><p class="mut">Each staff laptop needs one. Type a name, create it, then send the file and the password by two different channels.</p>
{% if msg %}<div class="msg {{ 'good' if ok else 'bad' }}">{{ msg }}</div>{% endif %}
<div class="card"><form method="post" action="/issue"><input type="hidden" name="csrf" value="{{ csrf }}">
<label for="name">Certificate name</label><input id="name" name="name" type="text" required placeholder="for example priya-laptop" autocomplete="off" value="{{ form.name }}">
<label for="email">Person's email (optional, to send the file)</label><input id="email" name="email" type="email" placeholder="priya@example.org" value="{{ form.email }}">
<label for="phone">WhatsApp number (optional, with country code)</label><input id="phone" name="phone" type="text" inputmode="tel" placeholder="919876543210" value="{{ form.phone }}">
<label for="days">Valid for (days)</label><input id="days" name="days" type="number" min="1" max="{{ max_days }}" value="{{ form.days or 365 }}">
<p><button type="submit">Create certificate</button></p></form></div>
<h2>Issued certificates</h2>
{% if rows %}<div class="card"><table><tr><th>Name</th><th>Expires</th><th>Status</th><th>File on server</th><th></th></tr>
{% for r in rows %}<tr><td>{{ r.name }}</td><td>{{ r.expires_text }}</td>
<td class="{{ r.status }}">{% if r.status == 'expired' %}expired{% elif r.status == 'soon' %}{{ r.days_left }} days left{% else %}valid ({{ r.days_left }} days){% endif %}</td>
<td>{{ 'yes' if r.has_file else 'removed' }}</td><td><a href="/cert/{{ r.name }}">Open</a></td></tr>{% endfor %}</table></div>
{% else %}<p class="mut">None yet.</p>{% endif %}
<form method="post" action="/quit"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="sec" type="submit">Finish and close this tool</button></form>
""")

DETAIL = PAGE.replace("{% block body %}{% endblock %}", """
<p><a href="/">&larr; All certificates</a></p><h1>{{ name }}</h1>
{% if msg %}<div class="msg {{ 'good' if ok else 'bad' }}">{{ msg }}</div>{% endif %}
<div class="card"><p><strong>Expires:</strong> {{ d.expires_text }} <span class="{{ d.status }}">({% if d.status == 'expired' %}expired{% else %}{{ d.days_left }} days left{% endif %})</span></p>
<p class="mut">Fingerprint recorded in the audit log: {{ d.sha1 }}</p><p class="mut">File on the server: {{ 'yes' if has_file else 'removed' }}</p></div>
{% if password %}<div class="card"><strong>Password</strong> <span class="mut">(shown only while this tool is open; it is not saved anywhere)</span>
<code class="pw" id="pw">{{ password }}</code><button type="button" onclick="copyPw()" id="cp">Copy password</button><span id="copied" class="mut"></span></div>
{% else %}<div class="card mut">The password was shown only when the certificate was created and is not stored. If it is lost, delete this certificate's files and create a new one with another name.</div>{% endif %}
{% if has_file %}<div class="card"><h2 style="margin-top:0">Get the file to the person</h2>
<p><a class="btn" href="/download/{{ name }}">Download .p12</a>
<form method="post" action="/download-delete/{{ name }}" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="sec" type="submit">Download and delete from server</button></form></p>
<form method="post" action="/email/{{ name }}"><label for="to">Send the .p12 file by email (the password is NOT included)</label>
<input id="to" name="to" type="email" required value="{{ email }}" placeholder="person@example.org"><input type="hidden" name="csrf" value="{{ csrf }}"><button type="submit">Send by email</button></form>
{% if wa %}<p><a class="btn sec" href="{{ wa }}" target="_blank" rel="noopener noreferrer">Send the password on WhatsApp</a></p>{% endif %}
<p class="mut">Best practice: the file by email, the password by WhatsApp or phone. Never both in the same message.</p>
<form method="post" action="/delete/{{ name }}" onsubmit="return confirm('Delete the .p12 file from the server? The certificate stays valid until it expires.')"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="danger" type="submit">Delete the file from the server</button></form></div>{% endif %}
<script>function copyPw(){var t=document.getElementById('pw');var r=document.createRange();r.selectNodeContents(t);var s=getSelection();s.removeAllRanges();s.addRange(r);
var ok=false;try{ok=document.execCommand('copy')}catch(e){}if(!ok&&navigator.clipboard){navigator.clipboard.writeText(t.textContent);ok=true}
document.getElementById('copied').textContent=ok?' Copied':' Press and hold the password to copy it'}</script>
""")


def create_app(mgr: Manager) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    @app.before_request
    def gate():
        mgr.touch()
        sid = request.cookies.get("cm", "")
        if mgr.session_id and same(sid, mgr.session_id):
            return None
        t = request.args.get("t", "")
        if t and not mgr.token_used and same(t, mgr.token):
            mgr.token_used = True                            # the link works once; it cannot be reused from history
            mgr.session_id, mgr.csrf = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            resp = redirect(request.path)
            resp.set_cookie("cm", mgr.session_id, httponly=True, samesite="Strict", path="/")
            return resp
        return Response("Open the one-time link printed in the terminal where you started this tool.", 403, mimetype="text/plain")

    @app.before_request
    def csrf():
        if request.method == "POST" and not (mgr.csrf and same(request.form.get("csrf", ""), mgr.csrf)):
            abort(400)

    @app.after_request
    def headers(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        return resp

    def index(msg="", ok=True, form=None):
        f = {"name": "", "email": "", "phone": "", "days": "", **(form or {})}
        return render_template_string(INDEX, rows=mgr.listing(), csrf=mgr.csrf, msg=msg, ok=ok, form=f, max_days=MAX_DAYS)

    def detail(name, msg="", ok=True):
        try:
            crt = mgr.path(name, "crt")
        except ToolError:
            abort(404)
        if not crt.exists():
            abort(404)
        d = cert_details(crt)
        s = mgr.secrets.get(name) or {}
        has_file = mgr.path(name, "p12").exists()
        return render_template_string(DETAIL, name=name, d=d, has_file=has_file, csrf=mgr.csrf, msg=msg, ok=ok,
                                      password=s.get("password", "") if has_file else "", email=s.get("email", ""),
                                      wa=mgr.whatsapp_link(name, d["expires_text"]) if has_file else None)

    @app.get("/")
    def home():
        return index()

    @app.post("/issue")
    def do_issue():
        form = {k: request.form.get(k, "").strip() for k in ("name", "email", "phone", "days")}
        try:
            days = int(form["days"] or 365)
            r = mgr.create(form["name"], days, clean_email(form["email"]), clean_phone(form["phone"]))
        except ValueError:
            return index("The number of days must be a whole number.", False, form), 400
        except ToolError as exc:
            return index(str(exc), False, form), 400
        return redirect(f"/cert/{r['name']}")

    @app.get("/cert/<name>")
    def show(name):
        return detail(name)

    @app.get("/download/<name>")
    def download(name):
        try:
            p = mgr.path(name, "p12")
        except ToolError:
            abort(404)
        if not p.exists():
            abort(404)
        return Response(p.read_bytes(), mimetype="application/x-pkcs12", headers={"Content-Disposition": f'attachment; filename="{name}.p12"'})

    @app.post("/download-delete/<name>")
    def download_delete(name):
        try:
            p = mgr.path(name, "p12")
        except ToolError:
            abort(404)
        if not p.exists():
            abort(404)
        data = p.read_bytes()
        mgr.delete_files(name)
        return Response(data, mimetype="application/x-pkcs12", headers={"Content-Disposition": f'attachment; filename="{name}.p12"'})

    @app.post("/delete/<name>")
    def delete(name):
        try:
            mgr.path(name, "p12")
        except ToolError:
            abort(404)
        mgr.delete_files(name)
        return redirect("/")

    @app.post("/email/<name>")
    def email(name):
        try:
            p = mgr.path(name, "p12")
            crt = mgr.path(name, "crt")
        except ToolError:
            abort(404)
        if not p.exists() or not crt.exists():
            abort(404)
        try:
            to = clean_email(request.form.get("to", ""))
            if not to:
                raise ToolError("type the person's email address")
            subject, body = mgr.email_text(name, cert_details(crt)["expires_text"])
            how = mgr.sender(mgr.settings, to, subject, body, f"{name}.p12", p.read_bytes())
        except (ToolError, MailError) as exc:
            return detail(name, str(exc), False), 400
        if how == "console":
            return detail(name, "Development mode (MAIL_MODE=console): the email was printed in the terminal, NOT sent.", True)
        return detail(name, f"The certificate file was emailed to {to}. The password was not included: send it on WhatsApp or by phone.", True)

    @app.post("/quit")
    def quit_():
        mgr.shutdown()
        return Response("Closed. The CA passphrase has been wiped from memory. You can close this tab.", mimetype="text/plain")

    return app


def serve(mgr: Manager, host: str, port: int) -> None:
    import logging
    from werkzeug.serving import make_server
    logging.getLogger("werkzeug").setLevel(logging.ERROR)      # the request log would print the one-time link's token
    app = create_app(mgr)
    server = make_server(host, port, app, threaded=True)
    mgr.server = server

    def watch():
        while True:
            time.sleep(5)
            if mgr.idle_expired():
                print("\nClosing: nobody used the page for a while. The CA passphrase has been wiped.", flush=True)
                mgr.shutdown()
                return
    threading.Thread(target=watch, daemon=True).start()
    print("\nDevice certificate manager is running.")
    print(f"Open this link in your browser (it works ONCE):\n\n    http://{host}:{port}/?t={mgr.token}\n")
    if host == "127.0.0.1":
        print("It listens on this machine only. From your own computer use an SSH tunnel first:\n"
              f"    ssh -L {port}:127.0.0.1:{port} <user>@<server>\n")
    print("Press Ctrl+C to stop it. It also closes itself after an idle period.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        mgr.wipe()
        print("Stopped. The CA passphrase is gone from memory.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", help="127.0.0.1 or a Tailscale address (default: this server's Tailscale address, else 127.0.0.1)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--idle-minutes", type=float, default=20)
    ap.add_argument("--ca-pass-env", help="name of an environment variable holding the CA passphrase (default: it asks you)")
    ap.add_argument("--root", default=str(ROOT), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.root)
    try:
        pass_env = a.ca_pass_env or PASS_ENV
        if not a.ca_pass_env:
            os.environ[PASS_ENV] = getpass.getpass("CA passphrase (the one you chose in make-certs.sh): ")
        verify_ca_passphrase(root / "certs" / "ca-private" / "ca.key", pass_env)
        host = pick_bind_address(a.host)
        env = root / ".env"
        settings = load_settings(env if env.is_file() else None)
        serve(Manager(root, pass_env, settings, idle_minutes=a.idle_minutes), host, a.port)
        return 0
    except ToolError as exc:
        print(f"Cannot start: {exc}")
        return 1
    finally:
        if not a.ca_pass_env:
            os.environ.pop(PASS_ENV, None)


if __name__ == "__main__":
    sys.exit(main())
