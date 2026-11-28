"""Phase 2 test app. Proves the identity + device gate works.
Replaced by the real Offer Desk app in Phase 4."""
from html import escape
from flask import Flask, request, abort

app = Flask(__name__)


def is_request_trusted(headers):
    # Both signals must be present: device cert verified by Nginx (mTLS)
    # AND a Google identity passed through by oauth2-proxy.
    return headers.get("X-Device-Verified") == "true" and bool(
        headers.get("X-Forwarded-Email")
    )


@app.before_request
def gate():
    if request.path == "/healthz":
        return None
    if not is_request_trusted(request.headers):
        abort(403)


@app.get("/healthz")
def healthz():
    return "ok"


@app.get("/")
def whoami():
    h = request.headers
    rows = [
        ("Signed in as (Google)", h.get("X-Forwarded-Email", "")),
        ("Device verified (mTLS)", h.get("X-Device-Verified", "")),
        ("Device certificate", h.get("X-Client-Cert-DN", "")),
        ("Certificate fingerprint", h.get("X-Client-Cert-Fingerprint", "")),
    ]
    body = "".join(
        f"<tr><th>{escape(k)}</th><td>{escape(v)}</td></tr>" for k, v in rows
    )
    return f"""<!doctype html><title>Offer Desk - gate check</title>
<style>body{{font-family:system-ui;max-width:640px;margin:60px auto;padding:0 20px}}
th{{text-align:left;padding:8px 16px 8px 0;color:#555}}td{{padding:8px 0;font-family:monospace}}
.ok{{color:#0a7d33;font-weight:600}}</style>
<h2 class="ok">Gate passed: identity and device both verified</h2>
<table>{body}</table>"""
