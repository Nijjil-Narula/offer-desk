"""Phase 4 self-check. Drives the real candidate portal (in-process) against your real Postgres + Vault.
Emails are captured instead of sent. Run from the project root:   python phase4_check.py
Synthetic data only; cleans up after itself."""
from __future__ import annotations

import io
import logging
import re
import smtplib
import sys
import traceback
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path

from psycopg2.extras import RealDictCursor

from core import audit, cases, mailer, tokens
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app, connect_owner
from core.secret_store import VaultSecretStore
from portal.app import COOKIE, create_app
from portal.format import inr

TEST_ACTOR = "selftest@local"
BASE = "https://localhost"
UA = "SelfTest/1.0"
IP = "203.0.113.9"
results: list[tuple[bool, str]] = []
outbox: list[dict] = []

BREAKUP = [
    {"component": "Basic salary", "monthly": 77083, "annual": 925000},
    {"component": "House rent allowance", "monthly": 38542, "annual": 462500},
    {"component": "Special allowance", "monthly": 30833, "annual": 370000},
    {"component": "Employer provident fund", "monthly": 7708, "annual": 92500},
    {"component": "Total annual compensation", "monthly": 154167, "annual": 1850000, "is_total": True},
]


def check(name: str, condition: bool, note: str = "") -> bool:
    results.append((bool(condition), name))
    print(f"  {'PASS' if condition else 'FAIL'}  {name}" + (f"   <- {note}" if (note and not condition) else ""))
    return bool(condition)


def section(title: str) -> None:
    print(f"\n{title}")


def capture_mail(settings, *, to, subject, body, from_name):
    outbox.append({"to": to, "subject": subject, "body": body, "from_name": from_name})


def age_codes(owner, tok: str, seconds: int) -> None:
    """Pretend `seconds` have passed since the codes for this link were sent (for the resend-wait tests)."""
    with owner.cursor() as cur:
        cur.execute("UPDATE otp_challenges SET created_at = created_at - make_interval(secs => %s) WHERE token_hash = %s",
                    (seconds, tokens.hash_token(tok)))
    owner.commit()


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


class Browser:
    """A tiny browser: keeps cookies, always speaks https, sends a fixed User-Agent and IP."""

    def __init__(self, app, ua: str = UA):
        self.c = app.test_client()
        self.ua = ua

    def _h(self, extra=None):
        h = {"User-Agent": self.ua, "X-Real-IP": IP}
        h.update(extra or {})
        return h

    def get(self, path, **kw):
        return self.c.get(path, base_url=BASE, headers=self._h(kw.pop("headers", None)), **kw)

    def post(self, path, data=None, **kw):
        return self.c.post(path, data=data or {}, base_url=BASE, headers=self._h(kw.pop("headers", None)), **kw)

    @staticmethod
    def text(resp) -> str:
        return resp.get_data(as_text=True)


def main() -> int:
    s = load_settings()
    owner, app_conn = connect_owner(s), connect_app(s)
    crypto = VaultTransitProvider.from_settings(s)
    store = VaultSecretStore.from_settings(s)
    app = create_app(settings=s, crypto=crypto, store=store, mail_sender=capture_mail)
    app.config["TESTING"] = True

    def new_case(tag: str, letter_type="FULL_TIME", org="gati"):
        ref = cases.create_case(
            app_conn, crypto, org_id=org, letter_type=letter_type, role_title="Programme Associate",
            created_by=TEST_ACTOR, candidate_name=f"Zephyr Quillfeather {tag}",
            candidate_email=f"quillfeather.{tag}@example.com",
            comp_inputs={"annual_ctc": 1850000, "breakup": BREAKUP}, salary_band_label="15-25 L",
            joining_date="2027-01-15")
        raw = tokens.issue_token(app_conn, ref.case_id, "INTAKE", TEST_ACTOR)
        cases.mark_link_sent(app_conn, ref.case_id, actor=TEST_ACTOR)
        return ref, raw

    def login(b: Browser, raw: str):
        """Request a code, read it from the captured email, confirm it. Returns the verify response."""
        b.post(f"/portal/t/{raw}/send-code")
        code = re.search(r"\n\s+(\d{6})\n", outbox[-1]["body"]).group(1)
        return b.post(f"/portal/t/{raw}/verify", {"code": code}), code

    def one(sql, params=()):
        with owner.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
        owner.rollback()
        return row

    created = []
    try:
        section("1. Pages are safe by construction")
        tdir = Path(__file__).parent / "portal" / "templates"
        bad_inline, bad_style, bad_handlers, bad_urls = [], [], [], []
        for f in sorted(tdir.glob("*.html")):
            t = f.read_text(encoding="utf-8")
            if re.search(r"<script(?![^>]*\bsrc=)", t): bad_inline.append(f.name)
            if re.search(r"\sstyle\s*=", t) or "<style" in t: bad_style.append(f.name)
            if re.search(r"\son[a-z]+\s*=", t): bad_handlers.append(f.name)
            if re.search(r"https?://", t): bad_urls.append(f.name)
        check("no inline scripts in any page", not bad_inline, str(bad_inline))
        check("no inline styles in any page", not bad_style, str(bad_style))
        check("no inline event handlers in any page", not bad_handlers, str(bad_handlers))
        check("no third-party resources in any page", not bad_urls, str(bad_urls))

        b = Browser(app)
        r = b.get("/portal/t/not-a-real-token")
        csp = r.headers.get("Content-Security-Policy", "")
        check("unknown link gets a friendly 404", r.status_code == 404 and "cannot find that link" in b.text(r))
        check("strict Content-Security-Policy is set", "default-src 'none'" in csp and "script-src 'self'" in csp
              and "unsafe-inline" not in csp and "unsafe-eval" not in csp and "frame-ancestors 'none'" in csp)
        check("other security headers are set", r.headers.get("X-Content-Type-Options") == "nosniff"
              and r.headers.get("Referrer-Policy") == "no-referrer" and r.headers.get("X-Frame-Options") == "DENY")
        check("pages are never cached", r.headers.get("Cache-Control") == "no-store")
        for asset in ("app.css", "app.js", "alpine.csp.min.js"):
            ra = b.get(f"/portal-static/{asset}")
            check(f"static file {asset} is served and cacheable", ra.status_code == 200
                  and "no-store" not in ra.headers.get("Cache-Control", "") and len(ra.data) > 100)
        css = b.text(b.get("/portal-static/app.css")); js = b.text(b.get("/portal-static/app.js"))
        check("the stylesheet draws a red border for invalid fields", "aria-invalid" in css and "--color-rose-500" in css)
        check("the page script has the same email and phone rules as the server", "emailLooksReal" in js and "tidyPhone" in js)
        check("a link longer than any real token is rejected quickly", b.get("/portal/t/" + "a" * 300).status_code == 404)

        section("2. Happy path: link -> code -> notice -> details -> done")
        ref, raw = new_case("a"); created.append(ref)
        b = Browser(app)
        r = b.get(f"/portal/t/{raw}")
        check("a valid link shows the welcome page with the organisation name", r.status_code == 200 and "GATI Foundation" in b.text(r))
        check("welcome page does not reveal the candidate's name or email",
              "Zephyr" not in b.text(r) and "quillfeather" not in b.text(r))
        check("the session pages are closed before the code is confirmed", b.get("/portal/s/notice").status_code == 401)

        r = b.post(f"/portal/t/{raw}/send-code")
        check("asking for a code redirects to the code page", r.status_code == 303 and r.headers["Location"].endswith("/verify"))
        mail = outbox[-1]
        check("the code email goes to the candidate's address", mail["to"] == "quillfeather.a@example.com")
        check("the email is sent under the organisation's name", "GATI Foundation" in mail["from_name"])
        check("the code is in the email body but not the subject",
              re.search(r"\d{6}", mail["body"]) and not re.search(r"\d{6}", mail["subject"]))
        check("the email carries no name, salary or link",
              not any(x in mail["body"] + mail["subject"] for x in ("Zephyr", "Quillfeather", "quillfeather", "1850000", "18,50,000", "http")))
        code = re.search(r"\n\s+(\d{6})\n", mail["body"]).group(1)

        wrong = "000000" if code != "000000" else "111111"
        r = b.post(f"/portal/t/{raw}/verify", {"code": wrong})
        check("a wrong code is refused with the attempts left", r.status_code == 400 and "2 attempts left" in b.text(r))
        r = b.post(f"/portal/t/{raw}/verify", {"code": code})
        cookies = [h for h in r.headers.getlist("Set-Cookie") if h.startswith(COOKIE + "=")]
        check("the right code logs the candidate in", r.status_code == 303 and len(cookies) == 1)
        ck = cookies[0] if cookies else ""
        check("session cookie is __Host-, Secure, HttpOnly, SameSite=Strict, no Domain",
              ck.startswith("__Host-") and "Secure" in ck and "HttpOnly" in ck and "SameSite=Strict" in ck
              and "Domain" not in ck and "Path=/" in ck)
        check("the link token is not in the redirect address", raw not in r.headers["Location"])
        r2 = b.post(f"/portal/t/{raw}/verify", {"code": code})
        check("the same link cannot be used again", r2.status_code == 410 and "already been used" in b.text(r2))

        r = b.get("/portal/s/continue")
        check("continue sends a new candidate to the notice page", r.status_code == 303 and r.headers["Location"].endswith("/portal/s/notice"))
        r = b.get("/portal/s/notice"); html = b.text(r)
        check("the notice page shows no compensation figures at all", r.status_code == 200 and "18,50,000" not in html
              and "9,25,000" not in html and "1850000" not in html and "ompensation breakup" not in html)
        check("notice page shows the privacy notice and its version", "How we use your personal data" in html and "v0.2-demo" in html)
        check("the privacy notice no longer mentions referees", "referee" not in html.lower() and "reference" not in html.lower())
        check("the link token never appears in a session page", raw not in html)
        csrf = csrf_of(html)
        check("forms carry a CSRF token", len(csrf) >= 20)

        r = b.post("/portal/s/notice", {"action": "accept", "consent": "yes"})
        check("a form without the CSRF token is refused", r.status_code == 400)
        r = b.post("/portal/s/notice", {"action": "accept", "consent": "yes", "csrf_token": "x" * len(csrf)})
        check("a form with a wrong CSRF token is refused", r.status_code == 400)
        r = b.post("/portal/s/notice", {"action": "accept", "csrf_token": csrf})
        check("accepting without ticking the consent box is refused", r.status_code == 400 and "tick the box" in b.text(r))
        check("... and nothing was recorded", one("SELECT status FROM candidate_cases WHERE case_id=%s", (ref.case_id,))["status"] == "LINK_SENT")
        r = b.post("/portal/s/notice", {"action": "accept", "consent": "yes", "csrf_token": csrf})
        check("accepting with consent moves on to the details page", r.status_code == 303 and r.headers["Location"].endswith("/portal/s/continue"))
        consent = one("SELECT notice_version, decision, ip, user_agent_hash FROM consent_records WHERE case_id=%s", (ref.case_id,))
        check("consent is recorded with notice version, IP and a hashed browser id",
              consent and consent["notice_version"] == "v0.2-demo" and consent["decision"] == "ACCEPTED"
              and consent["ip"] == IP and len(consent["user_agent_hash"]) == 64)

        r = b.get("/portal/s/continue")
        check("continue now goes to the details form", r.headers["Location"].endswith("/portal/s/details"))
        html = b.text(b.get("/portal/s/details")); csrf = csrf_of(html)
        good = {"csrf_token": csrf, "permanent_address": "42 Quillfeather Lane, Syntheticville", "location": "Testville",
                "phone": "9000000001", "email": "Quillfeather.A@Gmail.com"}
        check("the details page has no references section", "ref_name" not in html and "eference" not in html)
        check("the details form has the live-validation hooks and a numeric phone keyboard",
              'x-data="details"' in html and "novalidate" in html and 'inputmode="numeric"' in html)
        r = b.post("/portal/s/details", {**good, "phone": "abc"}); t = b.text(r)
        check("an invalid phone number is explained under its own field", r.status_code == 400 and "Enter exactly 10 digits, numbers only." in t)
        check("... with only that field marked invalid (red border)",
              re.search(r'<input[^>]*name="phone"[^>]*aria-invalid="true"', t) is not None
              and re.search(r'<input[^>]*name="email"[^>]*aria-invalid="true"', t) is None
              and re.search(r'<textarea[^>]*aria-invalid="true"', t) is None)
        check("the form keeps what the candidate typed", "42 Quillfeather Lane" in t)
        for label, over, message in [
            ("a phone number that is too short", {"phone": "12345"}, "Enter exactly 10 digits, numbers only."),
            ("a phone number that is too long", {"phone": "98765432101"}, "Enter exactly 10 digits, numbers only."),
            ("a phone number with +91 in front", {"phone": "+919876543210"}, "Enter exactly 10 digits, numbers only."),
            ("an email with no domain", {"email": "someone"}, "Enter a real email address, like name@gmail.com."),
            ("an email on a made-up test domain", {"email": "someone@example.com"}, "Enter a real email address, like name@gmail.com."),
            ("a missing email", {"email": ""}, "Enter a real email address, like name@gmail.com."),
            ("a missing address", {"permanent_address": ""}, "Enter your permanent address."),
            ("a missing city", {"location": " "}, "Enter your current city or town."),
        ]:
            r = b.post("/portal/s/details", {**good, **over})
            check(f"{label} is refused with its message", r.status_code == 400 and message in b.text(r))
        r = b.post("/portal/s/details", {"csrf_token": csrf, "permanent_address": "", "location": "", "phone": "1", "email": "x"}); t = b.text(r)
        check("with every field wrong, each shows its own message and its own red border",
              all(m in t for m in ("Enter your permanent address.", "Enter your current city or town.", "Enter exactly 10 digits, numbers only.",
                                   "Enter a real email address, like name@gmail.com.")) and t.count('aria-invalid="true"') == 4)
        r = b.post("/portal/s/details", {**good, "permanent_address": "<script>alert(1)</script>", "phone": "abc"})
        check("markup typed into a field is escaped, not executed",
              "&lt;script&gt;alert(1)&lt;/script&gt;" in b.text(r) and "<script>alert(1)" not in b.text(r))

        r = b.post("/portal/s/details", good)
        check("valid details are accepted", r.status_code == 303)
        row = one("SELECT status, candidate_ct FROM candidate_cases WHERE case_id=%s", (ref.case_id,))
        check("case reaches DETAILS_SUBMITTED and the details are ciphertext",
              row["status"] == "DETAILS_SUBMITTED" and row["candidate_ct"].startswith("vault:v1:"))
        dump = one("SELECT row_to_json(c)::text AS t FROM candidate_cases c WHERE case_id=%s", (ref.case_id,))["t"]
        check("no plaintext address, phone, name or email in the database",
              not any(x in dump for x in ("Quillfeather", "9000000001", "Gmail", "gmail", "example.com")))
        det = cases.read_section(app_conn, crypto, ref.case_id, "candidate", actor=TEST_ACTOR, purpose="selftest")
        check("details decrypt correctly (email stored lower-cased)", det["location"] == "Testville" and det["phone"] == "9000000001"
              and det["email"] == "quillfeather.a@gmail.com")
        check("no references are collected or stored",
              cases.read_section(app_conn, crypto, ref.case_id, "referees", actor=TEST_ACTOR, purpose="selftest") is None)
        r = b.get("/portal/s/done")
        check("the done page confirms and offers sign-out", r.status_code == 200 and "we have your details" in b.text(r))
        r = b.post("/portal/s/details", good)
        check("submitting twice is handled gracefully (no duplicate, no crash)", r.status_code == 303)
        csrf = csrf_of(b.text(r)) or csrf_of(b.text(b.get("/portal/s/done")))
        r = b.post("/portal/s/end", {"csrf_token": csrf})
        check("signing out works", r.status_code == 200 and "signed out" in b.text(r))
        check("the session is dead after sign-out", b.get("/portal/s/done").status_code == 401)
        sess_row = one("SELECT count(*) AS n FROM portal_sessions WHERE session_hash = %s",
                       (re.search(COOKIE + r"=([^;]+)", ck).group(1),))
        check("only a hash of the session cookie is stored", sess_row["n"] == 0)

        section("3. Brute-forcing the code over HTTP")
        ref2, raw2 = new_case("b"); created.append(ref2)
        b2 = Browser(app)
        b2.post(f"/portal/t/{raw2}/send-code")
        good_code = re.search(r"\n\s+(\d{6})\n", outbox[-1]["body"]).group(1)
        wrong = "000000" if good_code != "000000" else "111111"
        codes = [b2.post(f"/portal/t/{raw2}/verify", {"code": wrong}).status_code for _ in range(3)]
        check("three wrong codes lock the link (400, 400, then locked)", codes == [400, 400, 423], str(codes))
        r = b2.post(f"/portal/t/{raw2}/verify", {"code": good_code})
        check("a locked link rejects even the right code", r.status_code == 423 and "locked" in b2.text(r))
        check("no session was created for the locked link", COOKIE not in "".join(r.headers.getlist("Set-Cookie")))
        r = b2.post(f"/portal/t/{raw2}/send-code")
        check("a locked link cannot request more codes", r.status_code == 423)

        ref3, raw3 = new_case("c"); created.append(ref3)
        b3 = Browser(app)
        send3 = lambda: b3.post(f"/portal/t/{raw3}/send-code")
        wait_of = lambda r: int(re.search(r'data-wait="(\d+)"', b3.text(r)).group(1))
        check("the first code request is accepted", send3().status_code == 303)
        t = b3.text(b3.get(f"/portal/t/{raw3}/verify")); w = int(re.search(r'data-wait="(\d+)"', t).group(1))
        check("the code page counts down about a minute before a new code can be asked for", 50 <= w <= 60, str(w))
        check("... with the new-code button disabled and showing a clock",
              re.search(r'<button[^>]*disabled[^>]*>\s*Send a new code in [01]:\d\d', t) is not None)
        r = send3()
        check("asking again at once is turned away, with the countdown", r.status_code == 429
              and "Please wait before asking for another code" in b3.text(r) and 50 <= wait_of(r) <= 60)
        age_codes(owner, raw3, 61)
        check("after a minute the 2nd code is sent", send3().status_code == 303)
        age_codes(owner, raw3, 200)
        r = send3()
        check("after the 2nd code the wait is 4 minutes (200 seconds later, about 40 left)", r.status_code == 429 and 35 <= wait_of(r) <= 45)
        age_codes(owner, raw3, 45)
        check("after 4 minutes the 3rd code is sent", send3().status_code == 303)
        age_codes(owner, raw3, 590)
        r = send3()
        check("after the 3rd code the wait is 10 minutes (590 seconds later, about 10 left)", r.status_code == 429 and 5 <= wait_of(r) <= 15)
        age_codes(owner, raw3, 15)
        check("after 10 minutes the 4th and last code is sent", send3().status_code == 303)
        age_codes(owner, raw3, 86400)
        r = send3(); t = b3.text(r)
        check("a 5th code is refused for good, with a clear message and no resend button",
              r.status_code == 429 and "used all the codes" in t and 'x-data="resend"' not in t)
        t = b3.text(b3.get(f"/portal/t/{raw3}/verify"))
        check("the code page also shows that no more codes are available", "used all the codes" in t and 'x-data="resend"' not in t)
        check("GET on a POST-only address is refused", b3.get(f"/portal/t/{raw3}/send-code").status_code == 405)

        section("4. Session security")
        ref4, raw4 = new_case("d"); created.append(ref4)
        b4 = Browser(app); login(b4, raw4)
        cookie_val = b4.c.get_cookie(COOKIE).value
        check("a logged-in session works", b4.get("/portal/s/notice").status_code == 200)
        other = Browser(app, ua="Some-Other-Browser/9")
        other.c.set_cookie(COOKIE, cookie_val, domain="localhost")
        check("the same cookie from a different browser is rejected", other.get("/portal/s/notice").status_code == 401)
        check("... and that attempt ends the session for everyone", b4.get("/portal/s/notice").status_code == 401)
        forged = Browser(app); forged.c.set_cookie(COOKIE, "A" * 43, domain="localhost")
        check("a forged cookie is rejected", forged.get("/portal/s/notice").status_code == 401)

        ref5, raw5 = new_case("e"); created.append(ref5)
        b5 = Browser(app); login(b5, raw5)
        with owner.cursor() as cur:
            cur.execute("UPDATE portal_sessions SET last_seen_at = now() - interval '31 minutes' WHERE case_id=%s", (ref5.case_id,))
        owner.commit()
        check("a session idle for 31 minutes is rejected", b5.get("/portal/s/notice").status_code == 401)
        ref6, raw6 = new_case("f"); created.append(ref6)
        b6 = Browser(app); login(b6, raw6)
        with owner.cursor() as cur:
            cur.execute("UPDATE portal_sessions SET expires_at = now() - interval '1 minute' WHERE case_id=%s", (ref6.case_id,))
        owner.commit()
        check("a session past its 2-hour limit is rejected", b6.get("/portal/s/notice").status_code == 401)
        ref7, raw7 = new_case("g"); created.append(ref7)
        b7 = Browser(app); login(b7, raw7)
        r = b7.post("/portal/s/notice", {"action": "query", "csrf_token": csrf_of(b7.text(b7.get("/portal/s/notice"))),
                                         "message": "x" * 20000})
        check("an oversized request is refused before it is processed", r.status_code == 413)

        section("5. Questions and declining")
        ref8, raw8 = new_case("h"); created.append(ref8)
        b8 = Browser(app); login(b8, raw8)
        csrf = csrf_of(b8.text(b8.get("/portal/s/notice")))
        r = b8.post("/portal/s/notice", {"action": "query", "message": "   ", "csrf_token": csrf})
        check("an empty question is refused", r.status_code == 400 and "type your question" in b8.text(r))
        r = b8.post("/portal/s/notice", {"action": "query", "message": "y" * 1001, "csrf_token": csrf})
        check("a question over 1,000 characters is refused", r.status_code == 400)
        r = b8.post("/portal/s/notice", {"action": "query", "message": "Can the joining date move? zephyr-private-question", "csrf_token": csrf})
        check("a question is accepted and acknowledged", r.status_code == 200 and "have your question" in b8.text(r))
        q = one("SELECT message_ct FROM case_queries WHERE case_id=%s", (ref8.case_id,))
        check("the question is stored encrypted", q and q["message_ct"].startswith("vault:v1:") and "zephyr" not in q["message_ct"])
        check("the case is now QUERIED", one("SELECT status FROM candidate_cases WHERE case_id=%s", (ref8.case_id,))["status"] == "QUERIED")
        check("the notice cannot be re-submitted after a question", b8.get("/portal/s/notice").status_code == 303)

        ref9, raw9 = new_case("i"); created.append(ref9)
        b9 = Browser(app); login(b9, raw9)
        csrf = csrf_of(b9.text(b9.get("/portal/s/notice")))
        r = b9.post("/portal/s/notice", {"action": "decline", "csrf_token": csrf})
        check("declining closes the process politely", r.status_code == 200 and "process is closed" in b9.text(r))
        check("the decline is recorded", one("SELECT decision FROM consent_records WHERE case_id=%s", (ref9.case_id,))["decision"] == "DECLINED")
        check("no details can be submitted after declining", b9.get("/portal/s/details").status_code == 303)

        section("6. Under-18 candidates (internship)")
        ref10, raw10 = new_case("j", letter_type="INTERNSHIP"); created.append(ref10)
        b10 = Browser(app); login(b10, raw10)
        r = b10.get("/portal/s/continue")
        check("an internship asks the age question first", r.headers["Location"].endswith("/portal/s/age"))
        r = b10.get("/portal/s/notice")
        check("the notice cannot be reached without answering", r.status_code == 303)
        csrf = csrf_of(b10.text(b10.get("/portal/s/age")))
        r = b10.post("/portal/s/age", {"age": "minor", "csrf_token": csrf})
        check("under 18 stops the process with an explanation", r.status_code == 200 and "parent or guardian" in b10.text(r))
        check("the case is marked PARENTAL_CONSENT_REQUIRED",
              one("SELECT status FROM candidate_cases WHERE case_id=%s", (ref10.case_id,))["status"] == "PARENTAL_CONSENT_REQUIRED")
        r = b10.post("/portal/s/details", {"csrf_token": csrf, "permanent_address": "x", "location": "y", "phone": "9000000001"})
        check("no details are collected from them", one("SELECT candidate_ct FROM candidate_cases WHERE case_id=%s", (ref10.case_id,))["candidate_ct"] is None)

        ref11, raw11 = new_case("k", letter_type="INTERNSHIP"); created.append(ref11)
        b11 = Browser(app); login(b11, raw11)
        csrf = csrf_of(b11.text(b11.get("/portal/s/age")))
        r = b11.post("/portal/s/age", {"age": "adult", "csrf_token": csrf})
        r = b11.get("/portal/s/continue")
        check("an adult applicant goes on to the notice", r.headers["Location"].endswith("/portal/s/notice"))

        section("7. Erasure ends access")
        ref12, raw12 = new_case("l"); created.append(ref12)
        b12 = Browser(app); login(b12, raw12)
        cases.erase_case(app_conn, crypto, ref12.case_id, actor=TEST_ACTOR, reason="TEST_CLEANUP")
        check("an erased case's session stops working", b12.get("/portal/s/notice").status_code == 401)
        ref13, raw13 = new_case("m"); created.append(ref13)
        cases.erase_case(app_conn, crypto, ref13.case_id, actor=TEST_ACTOR, reason="TEST_CLEANUP")
        check("an erased case's link stops working", Browser(app).get(f"/portal/t/{raw13}").status_code in (404, 410))

        section("8. Email behaviour")
        ref14, raw14 = new_case("n"); created.append(ref14)

        def failing_mail(*a, **k):
            raise mailer.MailError("down")
        failing_app = create_app(settings=s, crypto=crypto, store=store, mail_sender=failing_mail)
        logged: list[logging.LogRecord] = []

        class Grab(logging.Handler):
            def emit(self, record):
                logged.append(record)
        grab = Grab()
        failing_app.logger.addHandler(grab)
        r = Browser(failing_app).post(f"/portal/t/{raw14}/send-code")
        failing_app.logger.removeHandler(grab)
        check("if the email cannot be sent the candidate is told, not shown an error", r.status_code == 502 and "could not send" in r.get_data(as_text=True))
        check("a failed FIRST delivery is not counted against the candidate",
              tokens.resend_state(app_conn, raw14).sends == 0 and tokens.resend_state(app_conn, raw14).wait_seconds == 0)
        check("... so they can ask again at once", Browser(app).post(f"/portal/t/{raw14}/send-code").status_code == 303)
        ref15, raw15 = new_case("o"); created.append(ref15)
        Browser(app).post(f"/portal/t/{raw15}/send-code")
        code_a = re.search(r"\n\s+(\d{6})\n", outbox[-1]["body"]).group(1)
        age_codes(owner, raw15, 61)
        r = Browser(failing_app).post(f"/portal/t/{raw15}/send-code"); t = r.get_data(as_text=True)
        check("a failed RESEND stays on the code page with an explanation", r.status_code == 502 and "could not send" in t and 'name="code"' in t)
        check("... and the code delivered earlier still works",
              Browser(app).post(f"/portal/t/{raw15}/verify", {"code": code_a}).status_code == 303)
        check("... and the reason is written to the log for you, without the candidate's address",
              any("could not be sent" in x.getMessage() and "down" in x.getMessage() for x in logged)
              and not any("quillfeather" in x.getMessage() for x in logged))
        subj, body = mailer.intake_link_email("GATI Foundation", "https://localhost:8444/portal/t/abc", 72)
        check("the link email has the link and organisation but no personal data",
              "https://localhost:8444/portal/t/abc" in body and "GATI Foundation" in subj and "72 hours" in body)
        try:
            mailer.build_message(from_name="X", from_addr="a@b.c", to="victim@example.com\nBcc: evil@example.com", subject="s", body="b")
            injected = True
        except ValueError:
            injected = False
        check("a newline in the recipient cannot inject extra email headers", not injected)
        buf = io.StringIO()
        with redirect_stdout(buf):
            mailer.send_email(replace(s, mail_mode="console"), to="a@b.c", subject="hello", body="body", from_name="X")
        check("console mail mode prints instead of sending", "[MAIL:console]" in buf.getvalue())
        try:
            mailer.send_email(replace(s, mail_mode="smtp", smtp_user="", smtp_password=""),
                              to="a@b.c", subject="s", body="b", from_name="X")
            refused = False
        except mailer.MailError:
            refused = True
        check("smtp mode refuses to run without credentials", refused)

        def smtp_fails_with(exc):
            class FakeSMTP:
                def __init__(self, *a, **k): pass
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def ehlo(self): pass
                def starttls(self, context=None): pass
                def login(self, user, password): raise exc
            real, smtplib.SMTP = smtplib.SMTP, FakeSMTP
            try:
                mailer.send_email(replace(s, mail_mode="smtp", smtp_user="a@b.c", smtp_password="hunter2hunter2xx"),
                                  to="quillfeather.z@example.com", subject="s", body="b", from_name="X")
            except mailer.MailError as err:
                return str(err)
            finally:
                smtplib.SMTP = real
            return ""
        msg = smtp_fails_with(smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted. BadCredentials"))
        check("a refused Gmail login reports the server's reason (code 535) and never the password",
              "535" in msg and "Username and Password not accepted" in msg and "hunter2" not in msg, msg)
        msg = smtp_fails_with(smtplib.SMTPDataError(553, b"5.1.3 The recipient address <quillfeather.z@example.com> is not valid"))
        check("a server reply that echoes the recipient is scrubbed of the address",
              "553" in msg and "quillfeather" not in msg and "<address>" in msg, msg)
        check("Indian number formatting", [inr(0), inr(999), inr(1000), inr(100000), inr(1850000), inr(12345678), inr(None)]
              == ["0", "999", "1,000", "1,00,000", "18,50,000", "1,23,45,678", "-"])

        section("9. Audit trail")
        ok, n, bad = audit.verify_chain(owner); owner.rollback()
        check(f"hash chain still verifies ({n} rows)", ok, f"first bad row {bad}")
        acts = {r["action"] for r in _all(owner, "SELECT DISTINCT action FROM audit_log WHERE case_id = %s", (ref.case_id,))}
        check("every step of the happy path was logged",
              {"case_created", "token_issued", "otp_issued", "otp_failed", "otp_verified", "consent_recorded",
               "details_submitted", "pii_read"} <= acts, str(sorted(acts)))
        check("the portal no longer reads a case's compensation to show it",
              not any("show_breakup" in r["detail"] for r in _all(owner, "SELECT detail FROM audit_log WHERE case_id = %s", (ref.case_id,))))
        leaked = _all(owner, "SELECT detail FROM audit_log WHERE case_id = %s", (ref.case_id,))
        check("no personal data in any audit entry for the case",
              not any(x in r["detail"] for r in leaked for x in ("Zephyr", "quillfeather", "Ashgrove", "90000")))

    except Exception:
        traceback.print_exc()
        results.append((False, "unexpected error (see traceback above)"))
    finally:
        try:
            owner.rollback()
            with owner.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT case_id, vault_pii_key, vault_referee_key FROM candidate_cases WHERE created_by = %s", (TEST_ACTOR,))
                for row in cur.fetchall():
                    for k in (row["vault_pii_key"], row["vault_referee_key"]):
                        try:
                            crypto.destroy_key(k)
                        except Exception:
                            pass
                cur.execute("DELETE FROM candidate_cases WHERE created_by = %s", (TEST_ACTOR,))
            owner.commit()
        except Exception:
            traceback.print_exc()
        owner.close(); app_conn.close()

    failed = [n for ok, n in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    for n in failed:
        print(f"  FAILED: {n}")
    return 1 if failed else 0


def _all(conn, sql, params=()):
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
    conn.rollback()
    return rows


if __name__ == "__main__":
    sys.exit(main())
