"""Staff dashboard (TA now; approver queue in Phase 7). Server-rendered, strict CSP, no third-party scripts.

Trust model: identity comes ONLY from headers set by oauth2-proxy (when REQUIRE_STAFF_LOGIN=true) and
nginx (device certificate, when REQUIRE_DEVICE_CERT=true). When both are sidelined for local/open demo use,
nginx strips any forged identity headers and routes straight to the app. Roles are enforced on the server for every route."""
from __future__ import annotations

import hmac
import re
import secrets
import uuid
from datetime import date
from functools import wraps

from flask import Flask, Response, abort, g, make_response, redirect, render_template, request, url_for
from psycopg2.extras import RealDictCursor

from core import cases, intake, letters, resume, review, rules, staff
from core import templates as tpl
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app
from core.mailer import MailError, send_email
from core.rules import IST

CSRF_COOKIE = "__Host-od_csrf"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
STATUSES = ("CREATED", "LINK_SENT", "QUERIED", "PARENTAL_CONSENT_REQUIRED", "CONSENTED", "DETAILS_SUBMITTED",
            "BLOCKED_NO_MASTER_TEMPLATE", "DRAFT_READY", "PENDING_APPROVAL", "APPROVED", "DISPATCHED", "ACCEPTED",
            "DECLINED", "ERASED")
STATUS_LABEL = {
    "CREATED": "Created", "LINK_SENT": "Link sent", "QUERIED": "Candidate asked a question",
    "PARENTAL_CONSENT_REQUIRED": "Parental consent required", "CONSENTED": "Consented",
    "DETAILS_SUBMITTED": "Ready to draft", "BLOCKED_NO_MASTER_TEMPLATE": "Blocked: no template",
    "DRAFT_READY": "Draft ready", "PENDING_APPROVAL": "Awaiting approval", "APPROVED": "Approved",
    "DISPATCHED": "Offer sent", "ACCEPTED": "Accepted", "DECLINED": "Declined", "ERASED": "Erased",
}
FLASH = {
    "created": "Case created and the secure link was emailed to the candidate.",
    "link": "A new secure link was emailed to the candidate. Earlier links no longer work.",
    "answered": "Marked as answered, and a fresh link was emailed to the candidate.",
    "draft": "Draft generated.",
    "saved": "Your edit was saved as a new version.",
    "reasons": "Reasons saved.",
    "submitted": "Submitted for approval.",
    "blocked": "No live master template exists for this letter. Drafting is stopped (P1) and a template request was opened.",
    "nolink": "The case was created but the email could not be sent. Use Resend link when email is working.",
}
FINDING_TEXT = {
    "UMBRELLA_ENTITY_PRINTED": "The letter prints the umbrella/mailbox entity's name. Confirm that is intended.",
    "CTC_OUTSIDE_BANDS": "The CTC is outside the policy salary bands. Expect the approver to ask why.",
    "STIPEND_OUTSIDE_TIER": "The stipend is outside the policy tier for this duration.",
    "PDF_URL_TEXT": "The letter text contains a web address.",
    "TOKEN_LEFT": "A {{ token }} placeholder is still in the text.",
    "VALUE_DIFFERS": "A value in the letter (such as the name or a date) no longer matches the record.",
    "VALUE_MISSING": "A required value is missing.",
    "CIN_MISMATCH": "The letter shows a CIN that is not this organisation's.",
    "CIN_MISSING": "The organisation's CIN is missing.",
    "ORG_NAME_MISSING": "The organisation's name is missing.",
    "OTHER_ORG_NAMED": "The letter names a different organisation.",
    "OTHER_ORG_CIN": "The letter shows another organisation's CIN.",
    "LETTERHEAD_ADDRESS_MISMATCH": "The registered office on the letterhead differs from the registry.",
    "COMP_TABLE_CELL": "A compensation table figure differs from the Rules Engine. Pay figures cannot be edited by hand.",
    "COMP_TABLE_ROWS": "The compensation table has the wrong number of rows.",
    "COMP_TABLE_MISSING": "The compensation table is missing.",
    "COMP_SUM": "The compensation columns do not add up.",
    "DATES": "The end date is not after the joining date.",
    "ORG_ID_MISSING": "The organisation's registration number is missing from the letter.",
    "REG_NO_MISMATCH": "The registration number in the letter differs from the registry.",
    "NOTICE_DIFFERS_FROM_POLICY": "The notice period differs from the policy default for this letter type.",
    "HTML_TAG": "The text produced a page element that is not allowed.",
    "HTML_ATTR": "The text produced an attribute that could load a resource.",
    "PDF_SHAPE": "The PDF could not be produced properly.",
    "PDF_PAGES": "The PDF has an unexpected number of pages.",
    "PDF_VALUE_MISSING": "A key value does not appear in the final PDF.",
}


def create_app(settings=None, crypto=None, roles=None, mail_sender=None) -> Flask:
    app = Flask(__name__, static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024      # only the resume upload may be this large (see gate)
    lazy = {"settings": settings, "crypto": crypto, "roles": roles}
    send = mail_sender or send_email

    def cfg():
        if lazy["settings"] is None:
            lazy["settings"] = load_settings()
        return lazy["settings"]

    def crypto_():
        if lazy["crypto"] is None:
            lazy["crypto"] = VaultTransitProvider.from_settings(cfg())
        return lazy["crypto"]

    def roles_():
        if lazy["roles"] is None:
            lazy["roles"] = staff.roles_from_settings(cfg())          # refuses to start on an unsafe role setup
        return lazy["roles"]

    roles_()  # fail at start-up, not at the first request

    def db():
        if "db" not in g:
            g.db = connect_app(cfg())
        return g.db

    def ip():
        return request.headers.get("X-Real-IP") or request.remote_addr

    @app.teardown_request
    def _close(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    # ------------------------------------------------------------------ identity, CSRF, headers
    @app.before_request
    def gate():
        if request.path == "/healthz":
            return None
        who = staff.identity_from_headers(
            request.headers,
            roles_(),
            require_device_cert=cfg().require_device_cert,
            require_staff_login=cfg().require_staff_login,
        )
        if who is None:
            msg = (
                "You are not signed in as authorised staff on a trusted device."
                if cfg().require_device_cert
                else "You are not signed in as authorised staff."
            )
            return make_response(render_template("forbidden.html", message=msg), 403)
        g.who = who
        if request.method == "POST" and request.endpoint != "resume_upload" and (request.content_length or 0) > 400 * 1024:
            return make_response(render_template("forbidden.html", message="That request was too large."), 413)
        if request.method == "POST":
            # The browser's Origin is compared with the PUBLIC address (not the Host the app sees: behind nginx and
            # oauth2-proxy that can differ). Every refusal says which check failed, so it can be diagnosed.
            origin = request.headers.get("Origin")
            allowed_origins = [o.strip().rstrip("/") for o in cfg().staff_public_origin.split(",") if o.strip()]
            if origin and origin.rstrip("/") not in allowed_origins:
                app.logger.warning("POST refused: Origin %r is not one of the public addresses %r", origin, allowed_origins)
                return make_response(render_template("forbidden.html", message="Request refused (code ORIGIN): the form was sent from an address the "
                                                     "dashboard does not recognise. Open the dashboard at " + (allowed_origins[0] if allowed_origins else "its public address") + "."), 400)
            if request.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
                return make_response(render_template("forbidden.html", message="Request refused (code CROSS_SITE): the browser says this form came from another site."), 400)
            sent = request.form.get("csrf_token", "").encode()
            have = request.cookies.get(CSRF_COOKIE, "").encode()
            if not have or not hmac.compare_digest(sent, have):
                return make_response(render_template("forbidden.html", message="That form expired (code CSRF). Go back, reload the page and try again."), 400)
        return None

    @app.after_request
    def _after(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        # NOT "no-referrer": with that policy Chrome sends "Origin: null" on same-origin form posts, which the Origin check
        # (rightly) refuses. "same-origin" still sends nothing to other sites, and Chrome then sends the real Origin.
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        if "who" in g and request.method == "POST":        # tie every state-changing request to the device certificate
            try:
                from core import audit
                try:
                    audit_case = uuid.UUID(str((request.view_args or {}).get("case_id", "")))
                except ValueError:
                    audit_case = None
                audit.record(db(), actor=g.who.email, action="staff_request", device_fp=g.who.device_fp or None, ip=ip(),
                             case_id=audit_case, detail={"endpoint": request.endpoint or "", "status": resp.status_code})
            except Exception:                                # never break the response for the audit row
                app.logger.warning("could not record staff_request audit row")
        if "who" in g and request.method == "GET" and request.cookies.get(CSRF_COOKIE) is None and resp.mimetype == "text/html":
            resp.set_cookie(CSRF_COOKIE, g.get("new_csrf") or secrets.token_urlsafe(32), secure=True, httponly=True, samesite="Strict", path="/")
        return resp

    @app.template_filter("ist")
    def _ist(dt):
        """Show timestamps in Indian Standard Time (the database stores UTC)."""
        return dt.astimezone(IST).strftime("%d %b %Y, %H:%M IST") if dt else "—"

    @app.context_processor
    def _ctx():
        token = request.cookies.get(CSRF_COOKIE)
        if token is None and "who" in g:
            g.new_csrf = token = secrets.token_urlsafe(32)
        from urllib.parse import urlparse
        host = (urlparse(cfg().portal_base_url).hostname or "").lower()
        portal_local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost") or host.endswith(".local")
        return {"portal_local": portal_local, "portal_base_url": cfg().portal_base_url,
                "who": g.get("who"), "csrf_token": token or "", "flash": FLASH.get(request.args.get("msg", "")),
                "FINDING_TEXT": FINDING_TEXT, "REASON_CODES": review.REASON_CODES, "STATUS_LABEL": STATUS_LABEL}

    def needs_ta(view):
        @wraps(view)
        def wrapper(*a, **k):
            if g.who.role != "TA":
                return make_response(render_template("forbidden.html", message="Only the talent acquisition team can do this."), 403)
            return view(*a, **k)
        return wrapper

    def load_case(case_id: str, *, pii: bool = False) -> dict:
        try:
            cid = uuid.UUID(case_id)
        except ValueError:
            abort(404)
        with db() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT c.case_id, c.rotating_case_ref, c.org_id, o.legal_name, c.letter_type, lt.label AS type_label, "
                        "c.role_title, c.status, c.salary_band_label, c.created_by, c.created_at, c.updated_at "
                        "FROM candidate_cases c JOIN org_registry o USING (org_id) JOIN letter_types lt ON lt.code = c.letter_type "
                        "WHERE c.case_id = %s", (cid,))
            row = cur.fetchone()
        if row is None:
            abort(404)
        if pii and (row["status"] in staff.TA_REVOKED_STATUSES):
            abort(make_response(render_template("forbidden.html", message=(
                "Access ended: this case was accepted by the candidate, so the TA no longer has access to the personal "
                "data (DPDP Act S.7(i)). The record has moved to HR." if row["status"] == "ACCEPTED" else
                "The personal data for this case has been erased.")), 403))
        return row

    # ------------------------------------------------------------------ pages
    @app.get("/healthz")
    def healthz():
        return "ok"

    @app.get("/")
    def home():
        status = request.args.get("status") or None          # "" (the "All" choice) means no filter, not "status equals nothing"
        if status and status not in STATUSES:
            abort(make_response(render_template("forbidden.html", message="Unknown status filter."), 400))
        return render_template("list.html", rows=intake.list_cases(db(), status), status=status, statuses=STATUSES,
                               counts=intake.status_counts(db()))

    FORM_FIELDS = ("pair", "candidate_name", "candidate_email", "designation", "notice_period_days", "joining_date",
                   "annual_ctc", "stipend_monthly", "duration_months")

    def form_context(values=None, errors=None, resume_note=None):
        pairs = []
        with db() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT org_id, legal_name FROM org_registry ORDER BY legal_name")
            orgs = list(cur.fetchall())
        for o in orgs:                                         # (not inside the block above: transactions must not nest)
            for t in tpl.offered_letter_types(db(), o["org_id"]):
                pairs.append({"value": f"{o['org_id']}|{t['code']}", "label": f"{o['legal_name']} \u2014 {t['label']}"})
        values = values or {}
        chosen = values.get("pair") or (pairs[0]["value"] if pairs else "")
        ltype = chosen.partition("|")[2]
        return {"pairs": pairs, "values": values, "errors": errors or {}, "resume_note": resume_note,
                "today": rules.today_ist().isoformat(),
                "off": {"annual_ctc": ltype == "INTERNSHIP", "stipend_monthly": ltype != "INTERNSHIP",
                        "duration_months": ltype == "FULL_TIME"}}

    def read_form():
        return {k: (request.form.get(k) or "").strip() for k in FORM_FIELDS}

    @app.get("/cases/new")
    @needs_ta
    def new_case():
        return render_template("new.html", **form_context())

    @app.post("/cases/new/resume")
    @needs_ta
    def resume_upload():
        """Read a PDF resume and pre-fill the empty fields. The file is not kept."""
        f, errors, note = read_form(), {}, None
        upload = request.files.get("resume")
        try:
            if upload is None or not upload.filename:
                raise resume.ResumeError("Choose a PDF file.")
            found = resume.extract_details(upload.read(resume.MAX_BYTES + 1))
        except resume.ResumeError as exc:
            errors["resume"] = str(exc)
        else:
            labels = {"candidate_name": "candidate name", "candidate_email": "email", "designation": "designation",
                      "notice_period_days": "notice period"}
            filled = []
            for key, label in labels.items():
                if key in found and not f[key]:
                    f[key] = str(found[key])
                    filled.append(label)
            from core import audit
            audit.record(db(), actor=g.who.email, action="resume_read", ip=ip(), detail={"filled": sorted(k for k in found)})
            missing = [labels[k] for k in labels if k not in found]
            note = {"filled": filled, "missing": missing, "notice_found": "notice_period_days" in found and "notice period" in filled}
        return make_response(render_template("new.html", **form_context(f, errors, note)), 422 if errors else 200)

    @app.post("/cases/new")
    @needs_ta
    def create_case():
        f = read_form()
        errors: dict[str, str] = {}
        org, _, ltype = f["pair"].partition("|")
        if f["pair"] not in {p["value"] for p in form_context()["pairs"]}:
            errors["pair"] = "Choose a letter type that has a live master template."
        for k, label in (("candidate_name", "Required."), ("designation", "Required.")):
            if not f[k]:
                errors[k] = label
        if not cases.looks_like_real_email(f["candidate_email"]):
            errors["candidate_email"] = "Enter a real email address, like name@gmail.com."
        try:
            joining = date.fromisoformat(f["joining_date"])
            if joining < rules.today_ist():
                errors["joining_date"] = "The joining date cannot be in the past."
        except ValueError:
            errors["joining_date"] = "Enter the joining date."
        if f["notice_period_days"] and not (f["notice_period_days"].isdigit() and 1 <= int(f["notice_period_days"]) <= 180):
            errors["notice_period_days"] = "Enter a whole number of days from 1 to 180, or leave blank for the policy default."
        comp, terms = {}, {}
        if f["notice_period_days"] and "notice_period_days" not in errors:
            terms["notice_period_days"] = int(f["notice_period_days"])
        if not errors.get("pair"):
            if ltype == "INTERNSHIP":
                if f["annual_ctc"]:
                    errors["annual_ctc"] = "Not used for an internship."
                comp = {"stipend_monthly": f["stipend_monthly"]}
                terms["duration_months"] = f["duration_months"]
            else:
                if f["stipend_monthly"]:
                    errors["stipend_monthly"] = "Only for internships."
                comp = {"annual_ctc": f["annual_ctc"]}
                if ltype == "FIXED_TERM_FT":
                    terms["duration_months"] = f["duration_months"]
                elif f["duration_months"]:
                    errors["duration_months"] = "A full-time letter has no duration."
        if not errors:
            try:
                ref = cases.create_case(db(), crypto_(), org_id=org, letter_type=ltype, role_title=f["designation"],
                                        created_by=g.who.email, candidate_name=f["candidate_name"],
                                        candidate_email=f["candidate_email"].lower(), comp_inputs=comp,
                                        joining_date=f["joining_date"], terms=terms, ip=ip())
            except (ValueError, rules.RuleViolation) as exc:
                errors["form"] = str(exc)
            else:
                try:
                    intake.issue_link(db(), crypto_(), cfg(), ref.case_id, actor=g.who.email, ip=ip(), mail_sender=send)
                except (MailError, intake.IntakeError):
                    return redirect(url_for("case_page", case_id=ref.case_id, msg="nolink"), 303)
                return redirect(url_for("case_page", case_id=ref.case_id, msg="created"), 303)
        return make_response(render_template("new.html", **form_context(f, errors)), 400)

    @app.get("/cases/<case_id>")
    def case_page(case_id):
        case = load_case(case_id)
        versions = letters.list_versions(db(), case["case_id"]) if g.who.role == "TA" and case["status"] not in staff.TA_REVOKED_STATUSES else []
        return render_template("case.html", c=case, versions=versions, timeline=intake.timeline(db(), case["case_id"]),
                               revealed=None, nolink=request.args.get("msg") == "nolink")

    @app.post("/cases/<case_id>/reveal")
    @needs_ta
    def reveal(case_id):
        case = load_case(case_id, pii=True)
        ta = cases.read_section(db(), crypto_(), case["case_id"], "ta_inputs", actor=g.who.email, purpose="dashboard_reveal", ip=ip())
        versions = letters.list_versions(db(), case["case_id"])
        return render_template("case.html", c=case, versions=versions, timeline=intake.timeline(db(), case["case_id"]),
                               revealed={"name": ta["candidate_name"]} if ta else None, nolink=False)

    @app.post("/cases/<case_id>/link")
    @needs_ta
    def resend_link(case_id):
        case = load_case(case_id, pii=True)
        try:
            intake.issue_link(db(), crypto_(), cfg(), case["case_id"], actor=g.who.email, ip=ip(), mail_sender=send)
        except (intake.IntakeError, MailError) as exc:
            return make_response(render_template("forbidden.html", message=str(exc)), 409)
        return redirect(url_for("case_page", case_id=case_id, msg="link"), 303)

    @app.get("/cases/<case_id>/questions")
    @needs_ta
    def questions(case_id):
        case = load_case(case_id, pii=True)
        return render_template("questions.html", c=case, qs=intake.read_queries(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip()))

    @app.post("/cases/<case_id>/questions/answered")
    @needs_ta
    def answered(case_id):
        case = load_case(case_id, pii=True)
        try:
            intake.answer_queries(db(), crypto_(), cfg(), case["case_id"], actor=g.who.email, ip=ip(), mail_sender=send)
        except (intake.IntakeError, MailError) as exc:
            return make_response(render_template("forbidden.html", message=str(exc)), 409)
        return redirect(url_for("case_page", case_id=case_id, msg="answered"), 303)

    @app.post("/cases/<case_id>/draft")
    @needs_ta
    def make_draft(case_id):
        case = load_case(case_id, pii=True)
        try:
            letters.generate_draft(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
        except tpl.NoMasterError:
            return redirect(url_for("case_page", case_id=case_id, msg="blocked"), 303)
        except letters.ValidationFailed as exc:
            return make_response(render_template("forbidden.html", message="The draft failed validation: " + "; ".join(
                FINDING_TEXT.get(f.code, f.code) for f in exc.findings if f.level == "error")), 422)
        except (letters.LetterError, tpl.TemplateError, cases.InvalidTransition, cases.ErasedError) as exc:
            return make_response(render_template("forbidden.html", message=str(exc)), 409)
        return redirect(url_for("case_page", case_id=case_id, msg="draft"), 303)

    @app.get("/cases/<case_id>/draft/<int:version>.pdf")
    @needs_ta
    def draft_pdf(case_id, version):
        case = load_case(case_id, pii=True)
        try:
            v = letters.read_version(db(), crypto_(), case["case_id"], version, actor=g.who.email, purpose="dashboard_pdf", ip=ip(), want_markdown=False)
        except (letters.LetterError, cases.ErasedError) as exc:
            abort(404 if "no such" in str(exc) else 409)
        resp = Response(v["pdf"], mimetype="application/pdf")
        resp.headers["Content-Disposition"] = 'inline; filename="offer-letter.pdf"'      # no name in the file name
        return resp

    @app.get("/cases/<case_id>/review")
    @needs_ta
    def review_page(case_id):
        case = load_case(case_id, pii=True)
        try:
            view = review.review_view(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
        except letters.LetterError as exc:
            return make_response(render_template("forbidden.html", message=str(exc)), 409)
        return render_template("review.html", c=case, v=view, text=view["markdown"], errors=None)

    @app.post("/cases/<case_id>/edit")
    @needs_ta
    def save_edit(case_id):
        case = load_case(case_id, pii=True)
        text = request.form.get("markdown", "")
        try:
            review.save_edit(db(), crypto_(), case["case_id"], text, actor=g.who.email, ip=ip())
        except review.NothingChanged:
            return redirect(url_for("review_page", case_id=case_id), 303)
        except letters.ValidationFailed as exc:
            view = review.review_view(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
            errs = [FINDING_TEXT.get(f.code, f.code) for f in exc.findings if f.level == "error"]
            return make_response(render_template("review.html", c=case, v=view, text=text, errors=errs), 422)
        except letters.LetterError as exc:
            view = review.review_view(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
            return make_response(render_template("review.html", c=case, v=view, text=text, errors=[str(exc)]), 422)
        return redirect(url_for("review_page", case_id=case_id, msg="saved"), 303)

    @app.post("/cases/<case_id>/reasons")
    @needs_ta
    def save_reasons(case_id):
        case = load_case(case_id, pii=True)
        latest = review.latest_version(db(), case["case_id"])
        problems = []
        for key, value in request.form.items():
            m = re.fullmatch(r"reason_(\d{1,3})", key)
            if not m or not value:
                continue
            n = int(m.group(1))
            try:
                review.code_deviation(db(), crypto_(), case["case_id"], latest["version"], n, value,
                                      request.form.get(f"note_{n}", ""), actor=g.who.email, ip=ip())
            except letters.LetterError as exc:
                problems.append(f"Change {n}: {exc}")
        if problems:
            view = review.review_view(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
            return make_response(render_template("review.html", c=case, v=view, text=view["markdown"], errors=problems), 422)
        if request.form.get("then") == "submit":          # one click: the reasons are saved above, now submit (same rules as the Submit button)
            return _submit(case)
        return redirect(url_for("review_page", case_id=case_id, msg="reasons"), 303)

    @app.post("/cases/<case_id>/submit")
    @needs_ta
    def submit(case_id):
        return _submit(load_case(case_id, pii=True))

    def _submit(case):
        case_id = case["case_id"]
        try:
            review.submit_for_approval(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
        except review.UncodedDeviations as exc:
            view = review.review_view(db(), crypto_(), case["case_id"], actor=g.who.email, ip=ip())
            return make_response(render_template("review.html", c=case, v=view, text=view["markdown"], errors=[str(exc)]), 422)
        except (letters.LetterError, cases.InvalidTransition) as exc:
            return make_response(render_template("forbidden.html", message=str(exc)), 409)
        return redirect(url_for("case_page", case_id=case_id, msg="submitted"), 303)

    @app.errorhandler(404)
    def _404(_e):
        return make_response(render_template("forbidden.html", message="Not found."), 404)

    @app.errorhandler(400)
    def _400(_e):
        return make_response(render_template("forbidden.html", message="The request could not be understood (code BAD_REQUEST)."), 400)

    @app.errorhandler(413)
    def _413(_e):
        return make_response(render_template("forbidden.html", message="That request was too large."), 413)

    return app


def get_app() -> Flask:
    return create_app()
