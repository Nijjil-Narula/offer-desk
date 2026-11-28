"""Candidate portal.

Pages are server-rendered with no third-party scripts, behind a strict Content-Security-Policy.
URL layout:
  /portal/t/<token>/...   the emailed link (before the one-time code is confirmed)
  /portal/s/...           pages that need a login session (after the code is confirmed)
The link token never appears in a URL after the code step."""
from __future__ import annotations

import hmac
from functools import wraps

from flask import Flask, g, make_response, redirect, render_template, request, url_for

from core import cases, sessions, tokens
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app
from core.mailer import MailError, otp_email, send_email
from core.secret_store import VaultSecretStore

from .format import inr
from .notice import NOTICE_VERSION, notice_sections

COOKIE = "__Host-od_session"        # the __Host- prefix makes browsers insist on Secure + Path=/ + no Domain
TOKEN_MAX_LEN = 100
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

LINK_PROBLEM_STATUS = {"expired": 410, "used": 410, "revoked": 410, "locked": 423, "invalid_token": 404}
FINISHED = ("DETAILS_SUBMITTED", "BLOCKED_NO_MASTER_TEMPLATE", "DRAFT_READY", "PENDING_APPROVAL",
            "APPROVED", "DISPATCHED", "ACCEPTED")


def create_app(settings=None, crypto=None, store=None, mail_sender=None) -> Flask:
    app = Flask(__name__, static_url_path="/portal-static")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    app.jinja_env.filters["inr"] = inr
    lazy = {"settings": settings, "crypto": crypto, "store": store}
    send = mail_sender or send_email

    # Built on first use, so the portal still starts (and shows a friendly error) if Vault is briefly down.
    def cfg():
        if lazy["settings"] is None:
            lazy["settings"] = load_settings()
        return lazy["settings"]

    def crypto_():
        if lazy["crypto"] is None:
            lazy["crypto"] = VaultTransitProvider.from_settings(cfg())
        return lazy["crypto"]

    def store_():
        if lazy["store"] is None:
            lazy["store"] = VaultSecretStore.from_settings(cfg())
        return lazy["store"]

    def db():
        if "db" not in g:
            g.db = connect_app(cfg())
        return g.db

    def ip():
        return request.headers.get("X-Real-IP") or request.remote_addr

    def ua():
        return (request.headers.get("User-Agent") or "")[:300]

    @app.teardown_request
    def _close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"          # the link token must never leak via Referer
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
        if not request.path.startswith("/portal-static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def _ctx():
        return {
            "demo_banner": cfg().demo_banner,
            "notice_version": NOTICE_VERSION,
            "csrf_token": g.sess.csrf_token if "sess" in g else "",
        }

    def page(template: str, status: int = 200, **ctx):
        return make_response(render_template(template, **ctx), status)

    # ------------------------------------------------------------------ link (before code)
    def link_problem(reason: str):
        return page("link_problem.html", LINK_PROBLEM_STATUS.get(reason, 404), reason=reason)

    def check_link(token: str):
        if len(token) > TOKEN_MAX_LEN:
            return None, link_problem("invalid_token")
        try:
            info = tokens.check_token(db(), token)
        except tokens.TokenError as exc:
            return None, link_problem(exc.reason)
        if info.purpose != "INTAKE":
            return None, link_problem("invalid_token")
        summary = cases.get_case_summary(db(), info.case_id)
        if summary is None or summary["status"] == "ERASED":
            return None, link_problem("invalid_token")
        return (info, summary), None

    @app.get("/portal/t/<token>")
    def landing(token):
        found, problem = check_link(token)
        if problem:
            return problem
        _info, summary = found
        return page("landing.html", org_name=summary["org_legal_name"], token=token, step=1)

    def resend_ctx(token: str) -> dict:
        state = tokens.resend_state(db(), token)
        return {"resend_wait": state.wait_seconds, "resend_blocked": state.blocked}

    @app.post("/portal/t/<token>/send-code")
    def send_code(token):
        found, problem = check_link(token)
        if problem:
            return problem
        info, summary = found
        org = summary["org_legal_name"]
        try:
            code = tokens.issue_otp(db(), token, store_(), ip=ip())
        except tokens.TokenError as exc:
            if exc.reason == "too_many_sends":      # the 4th code was sent already: no more for this link
                return page("verify.html", 429, org_name=org, token=token, step=1, resend_wait=0, resend_blocked=True)
            if exc.reason == "wait":                # asked again too soon: show the countdown
                return page("verify.html", 429, org_name=org, token=token, step=1, resend_wait=exc.retry_after,
                            resend_blocked=False, too_soon=True)
            return link_problem(exc.reason)
        try:
            ta = cases.read_section(db(), crypto_(), info.case_id, "ta_inputs", actor="system:portal", purpose="send_otp")
            subject, body = otp_email(org, code, int(tokens.OTP_TTL.total_seconds() // 60))
            send(cfg(), to=ta["candidate_email"], subject=subject, body=body, from_name=summary["sender_display_name"])
        except (MailError, cases.ErasedError) as exc:
            app.logger.warning("verification email could not be sent: %s", exc)
            tokens.release_failed_send(db(), token)       # an undelivered code must not count against the candidate
            message = "We could not send the email just now. Please try again in a minute."
            state = tokens.resend_state(db(), token)
            if state.sends > 0:                           # they already have an earlier code: stay on the code page
                return page("verify.html", 502, org_name=org, token=token, step=1, send_error=message,
                            resend_wait=state.wait_seconds, resend_blocked=state.blocked)
            return page("landing.html", 502, org_name=org, token=token, step=1, error=message)
        return redirect(url_for("verify_page", token=token), 303)

    @app.get("/portal/t/<token>/verify")
    def verify_page(token):
        found, problem = check_link(token)
        if problem:
            return problem
        return page("verify.html", org_name=found[1]["org_legal_name"], token=token, step=1, **resend_ctx(token))

    @app.post("/portal/t/<token>/verify")
    def verify_submit(token):
        found, problem = check_link(token)
        if problem:
            return problem
        _info, summary = found
        issued = {}

        def start_session(cur, case_id, purpose):          # runs in the same transaction as the code check
            issued["cookie"], issued["csrf"] = sessions.create_session(cur, case_id, purpose, ua())

        result = tokens.verify_otp(db(), token, request.form.get("code", ""), store_(), ip=ip(), on_success=start_session)
        if result.ok:
            resp = redirect(url_for("go_next"), 303)
            resp.set_cookie(COOKIE, issued["cookie"], max_age=int(sessions.SESSION_ABSOLUTE.total_seconds()),
                            secure=True, httponly=True, samesite="Strict", path="/")
            return resp
        if result.reason in ("wrong_code", "otp_expired", "no_active_otp"):
            return page("verify.html", 400, org_name=summary["org_legal_name"], token=token, step=1,
                        reason=result.reason, attempts_left=result.attempts_left, **resend_ctx(token))
        return link_problem(result.reason)

    # ------------------------------------------------------------------ session pages
    def with_session(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            sess = sessions.load_session(db(), request.cookies.get(COOKIE), ua())
            if sess is None:
                return page("session_ended.html", 401)
            g.sess = sess
            g.summary = cases.get_case_summary(db(), sess.case_id)
            if g.summary is None or g.summary["status"] == "ERASED":
                return page("session_ended.html", 401)
            if request.method == "POST":
                sent = request.form.get("csrf_token", "").encode("utf-8")
                if not hmac.compare_digest(sent, sess.csrf_token.encode("utf-8")):
                    return page("error.html", 400, org_name=g.summary["org_legal_name"],
                                message="That form has expired. Please go back and try again.")
            return view(*args, **kwargs)
        return wrapper

    def ctx():
        return {"org_name": g.summary["org_legal_name"]}

    @app.get("/portal/s/continue")
    @with_session
    def go_next():
        status = g.summary["status"]
        if status == "PARENTAL_CONSENT_REQUIRED":
            return page("minor_stop.html", **ctx())
        if status == "DECLINED":
            return page("declined.html", **ctx())
        if status == "QUERIED":
            return page("query_sent.html", **ctx())
        if status == "LINK_SENT":
            if g.summary["may_involve_minor"] and not g.sess.age_confirmed:
                return redirect(url_for("age"), 303)
            return redirect(url_for("notice"), 303)
        if status == "CONSENTED":
            return redirect(url_for("details"), 303)
        if status in FINISHED:
            return redirect(url_for("done"), 303)
        return page("session_ended.html", 401)

    @app.route("/portal/s/age", methods=["GET", "POST"])
    @with_session
    def age():
        if g.summary["status"] != "LINK_SENT" or not g.summary["may_involve_minor"]:
            return redirect(url_for("go_next"), 303)
        if request.method == "POST":
            choice = request.form.get("age")
            if choice == "adult":
                sessions.confirm_age(db(), g.sess.session_hash)
                return redirect(url_for("go_next"), 303)
            if choice == "minor":
                cases.flag_minor(db(), g.sess.case_id, ip=ip())
                return page("minor_stop.html", **ctx())
            return page("age.html", 400, step=2, error="Please choose one of the options.", **ctx())
        return page("age.html", step=2, **ctx())

    def notice_page(status=200, **extra):
        return page("notice.html", status, step=2,
                    sections=notice_sections(g.summary["org_legal_name"], cfg().dpo_contact),
                    letter_label=g.summary["letter_type_label"], role_title=g.summary["role_title"], **ctx(), **extra)

    @app.route("/portal/s/notice", methods=["GET", "POST"])
    @with_session
    def notice():
        if g.summary["status"] != "LINK_SENT":
            return redirect(url_for("go_next"), 303)
        if g.summary["may_involve_minor"] and not g.sess.age_confirmed:
            return redirect(url_for("go_next"), 303)
        if request.method == "GET":
            return notice_page()
        action = request.form.get("action")
        try:
            if action == "accept":
                if request.form.get("consent") != "yes":
                    return notice_page(400, error="Please tick the box to confirm you have read the notice and consent.")
                cases.record_consent(db(), g.sess.case_id, notice_version=NOTICE_VERSION, decision="ACCEPTED",
                                     ip=ip(), user_agent=ua())
                return redirect(url_for("go_next"), 303)
            if action == "query":
                try:
                    cases.record_consent(db(), g.sess.case_id, notice_version=NOTICE_VERSION, decision="QUERIED",
                                         ip=ip(), user_agent=ua(), crypto=crypto_(),
                                         query_message=request.form.get("message", ""))
                except ValueError:
                    return notice_page(400, query_error="Please type your question (up to 1,000 characters).")
                return page("query_sent.html", **ctx())
            if action == "decline":
                cases.record_consent(db(), g.sess.case_id, notice_version=NOTICE_VERSION, decision="DECLINED",
                                     ip=ip(), user_agent=ua())
                return page("declined.html", **ctx())
        except cases.InvalidTransition:
            return redirect(url_for("go_next"), 303)        # e.g. a double-click: the first click already counted
        return notice_page(400, error="Please choose one of the options.")

    def parse_details():
        form = request.form
        return {k: form.get(k, "") for k in ("permanent_address", "location", "phone", "email")}

    @app.route("/portal/s/details", methods=["GET", "POST"])
    @with_session
    def details():
        if g.summary["status"] != "CONSENTED":
            return redirect(url_for("go_next"), 303)
        if request.method == "GET":
            return page("details.html", step=3, form={}, errors={}, **ctx())
        try:
            cases.save_candidate_details(db(), crypto_(), g.sess.case_id, details=parse_details(), ip=ip())
        except cases.DetailsInvalid as exc:                  # one message per field, shown under that field
            return page("details.html", 400, step=3, form=request.form, errors=exc.errors, **ctx())
        except ValueError as exc:
            return page("details.html", 400, step=3, form=request.form, errors={}, error=str(exc), **ctx())
        except cases.InvalidTransition:
            return redirect(url_for("go_next"), 303)
        return redirect(url_for("done"), 303)

    @app.get("/portal/s/done")
    @with_session
    def done():
        if g.summary["status"] not in FINISHED:
            return redirect(url_for("go_next"), 303)
        return page("done.html", step=4, **ctx())

    @app.post("/portal/s/end")
    @with_session
    def end():
        sessions.end_session(db(), g.sess.session_hash)
        resp = page("goodbye.html", **ctx())
        resp.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="Strict")
        return resp

    @app.get("/healthz")
    def healthz():
        return "ok"

    # ------------------------------------------------------------------ errors
    def error_page(status: int, message: str):
        return page("error.html", status, message=message)

    app.register_error_handler(404, lambda e: error_page(404, "We could not find that page."))
    app.register_error_handler(405, lambda e: error_page(405, "That action is not allowed."))
    app.register_error_handler(413, lambda e: error_page(413, "That request was too large."))
    app.register_error_handler(500, lambda e: error_page(500, "Something went wrong on our side. Please try again shortly."))
    return app


def get_app() -> Flask:           # gunicorn entry point:  portal.app:get_app()
    return create_app()
