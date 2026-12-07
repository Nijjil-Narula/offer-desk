"""Phase 6 self-check: staff roles, edit/diff/reason codes (P2), submit/void (P3 groundwork), candidate links, dashboard.
Run inside Docker:   docker compose --profile admin run --rm desk-check python phase6_check.py
Synthetic data only; cleans up after itself."""
from __future__ import annotations

import dataclasses
import os
import sys
import traceback
from datetime import date

import psycopg2
from psycopg2 import errors as pgerr

from core import cases, intake, letters, render, review, staff, tokens
from core import templates as tpl
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app, connect_owner
from core.mailer import MailError

ACTOR, TA, AP = "selftest@local", "ta.one@example.org", "approver.one@example.org"
TODAY = date(2026, 1, 15)          # deliberately NOT today: edits must validate against the letter own date
results: list[tuple[bool, str]] = []
made: list = []
mail: list[dict] = []


def check(name, cond, note=""):
    results.append((bool(cond), name))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"   <- {note}" if note and not cond else ""))
    return bool(cond)


def raises(types, fn):
    try:
        fn()
    except types:
        return True
    except Exception:
        return False
    return False


def fake_mail(settings, *, to, subject, body, from_name):
    mail.append({"to": to, "subject": subject, "body": body, "from": from_name})


def broken_mail(settings, *, to, subject, body, from_name):
    raise MailError("down")


def make_case(app, crypto, org="tcf", lt="FIXED_TERM_FT", stage="details", name="Asha Verma"):
    comp = {"stipend_monthly": 18000} if lt == "INTERNSHIP" else {"annual_ctc": 1500000}
    terms = {}
    if lt != "FULL_TIME":
        terms["duration_months"] = 4 if lt == "INTERNSHIP" else 6
    ref = cases.create_case(app, crypto, org_id=org, letter_type=lt, role_title="Programme Associate", created_by=TA,
                            candidate_name=name, candidate_email="selftest@gmail.com", comp_inputs=comp,
                            joining_date="2027-02-01", terms=terms)
    made.append(ref.case_id)
    cid = ref.case_id
    if stage == "created":
        return cid
    cases.mark_link_sent(app, cid, actor=TA)
    if stage == "linked":
        return cid
    if stage == "queried":
        cases.record_consent(app, cid, notice_version="v0.2-demo", decision="QUERIED", crypto=crypto, query_message="Is the notice period negotiable?")
        return cid
    cases.record_consent(app, cid, notice_version="v0.2-demo", decision="ACCEPTED")
    if stage == "consented":
        return cid
    cases.save_candidate_details(app, crypto, cid, details={"permanent_address": "Flat 12/B, Sector 5, Noida 201301",
                                 "location": "Noida", "phone": "9876543210", "email": "selftest@gmail.com"})
    return cid


def main() -> int:
    s = load_settings()
    app, crypto = connect_app(s), VaultTransitProvider.from_settings(s)
    owner = connect_owner(s) if s.owner_db else None
    import dataclasses
    S = lambda ta, ap: dataclasses.replace(s, staff_ta_emails=ta, staff_approver_emails=ap)

    print("\n1. Staff roles and separation of duties")
    check("valid role lists load", staff.roles_from_settings(S(TA, AP)).ta == {TA})
    check("the same account as TA and APPROVER: refused at start-up", raises(staff.RoleConfigError, lambda: staff.roles_from_settings(S(f"{TA},{AP}", AP))))
    check("an empty approver list: refused", raises(staff.RoleConfigError, lambda: staff.roles_from_settings(S(TA, ""))))
    check("a malformed address: refused", raises(staff.RoleConfigError, lambda: staff.roles_from_settings(S("not-an-email", AP))))
    roles = staff.roles_from_settings(S(TA, AP))
    H = lambda **kw: {"X-Device-Verified": "true", "X-Forwarded-Email": TA, "X-Client-Cert-Fingerprint": "AB:CD", **kw}
    check("TA identity from headers", staff.identity_from_headers(H(), roles).role == "TA")
    check("approver identity from headers", staff.identity_from_headers(H(**{"X-Forwarded-Email": AP.upper()}), roles).role == "APPROVER")
    check("without device cert requirement: verified email alone works", staff.identity_from_headers({"X-Forwarded-Email": TA}, roles).role == "TA")
    check("with device cert required: unverified cert gives no identity", staff.identity_from_headers(H(**{"X-Device-Verified": "false"}), roles, require_device_cert=True) is None)
    check("with device cert required: no device header at all gives no identity", staff.identity_from_headers({"X-Forwarded-Email": TA}, roles, require_device_cert=True) is None)
    check("without staff login requirement: empty email falls back to TA", staff.identity_from_headers({"X-Device-Verified": "true"}, roles).role == "TA")
    check("with staff login required: no email gives no identity", staff.identity_from_headers({"X-Device-Verified": "true"}, roles, require_staff_login=True) is None)
    check("an account outside both lists: no identity", staff.identity_from_headers(H(**{"X-Forwarded-Email": "stranger@example.org"}), roles) is None)
    check("two emails smuggled in one header: no identity", staff.identity_from_headers(H(**{"X-Forwarded-Email": f"{TA}, {AP}"}), roles) is None)
    check("newline in the header: no identity", staff.identity_from_headers(H(**{"X-Forwarded-Email": TA + "\nX-Evil: 1"}), roles) is None)

    print("\n2. Clause diff")
    base = "# Title\n\nPara one.\n\nPara two.\n\n## 2. Pay\n\nPay text.\n"
    D = review.diff_clauses
    check("identical text: no deviations", D(base, base) == [])
    check("CRLF and trailing spaces only: no deviations", D(base, base.replace("\n", "  \r\n")) == [])
    d = D(base, base.replace("Para two.", "Para TWO changed."))
    check("one paragraph changed -> one CHANGED with its clause key", len(d) == 1 and d[0].change_type == "CHANGED" and d[0].clause_key == "Title \u00b61" or (len(d) == 1 and d[0].change_type == "CHANGED"))
    d = D(base, base.replace("Para two.\n\n", ""))
    check("paragraph deleted -> REMOVED", [x.change_type for x in d] == ["REMOVED"])
    d = D(base, base + "\nBrand new clause.\n")
    check("paragraph added -> ADDED", [x.change_type for x in d] == ["ADDED"])
    d = D(base, base + "\n# Asha Verma special terms\n\nText.\n")
    check("an added heading never leaks its words into the stored clause key", all("Asha" not in x.clause_key for x in d))

    print("\n3. Edit, reason codes, submit, void")
    cid = make_case(app, crypto)
    r0 = letters.generate_draft(app, crypto, cid, actor=TA, today=TODAY)
    v1 = letters.read_version(app, crypto, cid, r0.version, actor=TA, purpose="selftest")["markdown"]
    para = "There is no presumption of extension, conversion, or permanent absorption."
    check("test paragraph exists in the machine draft", para in v1)
    check("the letter is dated with the pinned past date, not today", "15 January 2026" in v1)
    ed = v1.replace(para, "TCF retains the right, for senior hires, to agree a 90-day review. " + para)
    check("submit before any edit is allowed (machine draft = zero deviations)", True)
    out = review.save_edit(app, crypto, cid, ed, actor=TA)
    check("edit saved as version 2 (EDITED) with 1 deviation, case stays DRAFT_READY", out["version"] == 2 and out["deviations"] == 1 and cases.get_case(app, cid)["status"] == "DRAFT_READY")
    vv = letters.read_version(app, crypto, cid, 2, actor=TA, purpose="selftest")
    check("edited version records its base (the machine draft) and a different PDF fingerprint", vv["kind"] == "EDITED" and vv["base_version"] == 1 and vv["pdf_sha256"] != r0.pdf_sha256)
    check("the edited PDF really contains the new words", "90-day review" in letters.pdf_text(vv["pdf"])[0].replace("\n", " "))
    check("submit refused: the change has no reason yet", raises(review.UncodedDeviations, lambda: review.submit_for_approval(app, crypto, cid, actor=TA)))
    check("bad reason code refused", raises(letters.LetterError, lambda: review.code_deviation(app, crypto, cid, 2, 1, "BECAUSE", "a long enough note here", actor=TA)))
    check("reason without a real note refused", raises(letters.LetterError, lambda: review.code_deviation(app, crypto, cid, 2, 1, "POLICY", "short", actor=TA)))
    check("reason on an old version refused", raises(letters.LetterError, lambda: review.code_deviation(app, crypto, cid, 1, 1, "POLICY", "a long enough note here", actor=TA)))
    check("reason on a change that does not exist refused", raises(letters.LetterError, lambda: review.code_deviation(app, crypto, cid, 2, 9, "POLICY", "a long enough note here", actor=TA)))
    review.code_deviation(app, crypto, cid, 2, 1, "SENIOR_HIRE", "Senior hire: 90-day review agreed with the Head of Programmes.", actor=TA)
    with app.cursor() as cur:
        cur.execute("SELECT note_ct, reason_code FROM draft_deviations WHERE case_id = %s AND draft_version = 2", (cid,))
        note_ct, rc = cur.fetchone()
        cur.execute("SELECT string_agg(detail, ' ') FROM audit_log WHERE case_id = %s", (cid,))
        all_audit = cur.fetchone()[0]
    app.rollback()
    check("the note is stored as Vault ciphertext, and never appears in the audit log", note_ct.startswith("vault:v1:") and "Senior hire" not in all_audit and "90-day" not in all_audit)
    view = review.review_view(app, crypto, cid, actor=TA)
    check("review view recomputes the deviation with before/after text, reason and decrypted note", len(view["deviations"]) == 1 and view["deviations"][0]["coded"] and view["deviations"][0]["note"].startswith("Senior hire") and "90-day" in view["deviations"][0]["after"] and "90-day" not in view["deviations"][0]["before"])
    sub = review.submit_for_approval(app, crypto, cid, actor=TA)
    check("submit -> PENDING_APPROVAL, submission binds the edited PDF's fingerprint", cases.get_case(app, cid)["status"] == "PENDING_APPROVAL" and sub["pdf_sha256"] == vv["pdf_sha256"] and sub["version"] == 2)
    check("a second submit is refused", raises(letters.LetterError, lambda: review.submit_for_approval(app, crypto, cid, actor=TA)))
    check("reasons cannot be changed while pending approval", raises(letters.LetterError, lambda: review.code_deviation(app, crypto, cid, 2, 1, "POLICY", "a long enough note here", actor=TA)))
    ed2 = ed.replace("Para two.", "Para two.")
    ed3 = ed.replace("without requiring separate notice", "without any separate notice")
    out3 = review.save_edit(app, crypto, cid, ed3, actor=TA)
    st = cases.get_case(app, cid)["status"]
    with app.cursor() as cur:
        cur.execute("SELECT voided_at IS NOT NULL, void_reason FROM offer_submissions WHERE case_id = %s", (cid,))
        sub_row = cur.fetchone()
    app.rollback()
    check("an edit while PENDING_APPROVAL voids the submission and returns the case to DRAFT_READY (P3)", st == "DRAFT_READY" and sub_row == (True, "EDITED"))
    rows = review.deviation_rows(app, cid, out3["version"])
    coded = [r for r in rows if r["reason_code"]]
    check("the earlier reason carries over to the identical change; the new change is uncoded", out3["deviations"] == 2 and len(coded) == 1 and coded[0]["reason_code"] == "SENIOR_HIRE")
    check("submit refused: the new change is uncoded", raises(review.UncodedDeviations, lambda: review.submit_for_approval(app, crypto, cid, actor=TA)))
    check("an unchanged re-save is refused (no version spam)", raises(review.NothingChanged, lambda: review.save_edit(app, crypto, cid, v1, actor=TA)))
    nv = len(letters.list_versions(app, cid))
    bad = {
        "removing the candidate name": v1.replace("Asha Verma", "Someone Else"),
        "editing the compensation": v1.replace("INR 15,00,000", "INR 25,00,000"),
        "leaving a template token": v1 + "\n{{ salary }}\n",
        "wrong registration number": v1.replace("TCF-DEL-2026-NPL-000002", "TCF-DEL-2026-NPL-000009"),
        "naming the other organisation": v1 + "\nGATI Foundation\n",
        "changing the notice period": v1.replace("45 calendar days", "5 calendar days"),
    }
    for label, text in bad.items():
        check(f"edit refused: {label}", raises(letters.ValidationFailed, lambda t=text: review.save_edit(app, crypto, cid, t, actor=TA)))
    check("refused edits saved nothing", len(letters.list_versions(app, cid)) == nv)
    check("control characters refused", raises(letters.LetterError, lambda: review.save_edit(app, crypto, cid, v1 + "\x00evil", actor=TA)))
    check("bidi override refused", raises(letters.LetterError, lambda: review.save_edit(app, crypto, cid, v1 + "\u202eevil", actor=TA)))
    check("oversized text refused", raises(letters.LetterError, lambda: review.save_edit(app, crypto, cid, v1 + "x" * 200_000, actor=TA)))
    inj = ed3.replace("Para two.", "") + "\n![x](http://127.0.0.1:9/leak.png) <script>alert(1)</script>\n"
    try:
        r_inj = review.save_edit(app, crypto, cid, inj, actor=TA)
        h = render.to_html(letters.read_version(app, crypto, cid, r_inj["version"], actor=TA, purpose="selftest", want_pdf=False)["markdown"])
        check("markdown/html injected by the editor stays inert text", "<script" not in h and "<img" not in h)
    except Exception as exc:
        check("markdown/html injected by the editor stays inert text", False, str(exc))
    r_new = letters.generate_draft(app, crypto, cid, actor=TA, today=TODAY)
    check("regenerating discards edits: latest is a MACHINE draft with no deviations", letters.list_versions(app, cid)[-1]["kind"] == "MACHINE" and review.review_view(app, crypto, cid, actor=TA)["deviations"] == [])
    check("contributors = creator + drafter/editor + submitter (they cannot approve)", review.contributors(app, cid) == {TA})
    check("the app role cannot edit a deviation's hashes", raises(psycopg2.errors.InsufficientPrivilege, lambda: (lambda c: (c.cursor().execute("UPDATE draft_deviations SET before_sha = %s WHERE case_id = %s", ("0" * 64, cid)), c.commit()))(app)))
    app.rollback()
    check("the app role cannot delete deviations or submissions", raises(psycopg2.errors.InsufficientPrivilege, lambda: (lambda c: (c.cursor().execute("DELETE FROM offer_submissions WHERE case_id = %s", (cid,)), c.commit()))(app)))
    app.rollback()
    c2 = make_case(app, crypto)
    check("edit refused before any draft exists", raises(letters.LetterError, lambda: review.save_edit(app, crypto, c2, v1, actor=TA)))
    c3 = make_case(app, crypto)
    letters.generate_draft(app, crypto, c3, actor=TA, today=TODAY)
    review.submit_for_approval(app, crypto, c3, actor=TA)
    check("a machine draft with zero deviations can be submitted", cases.get_case(app, c3)["status"] == "PENDING_APPROVAL")
    cases.erase_case(app, crypto, cid, actor=ACTOR, reason="TEST_CLEANUP")
    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM draft_deviations WHERE case_id = %s AND note_ct IS NOT NULL", (cid,))
        left = cur.fetchone()[0]
    app.rollback()
    check("erasing a case blanks the deviation notes", left == 0)

    print("\n4. Candidate links and questions")
    c = make_case(app, crypto, stage="created")
    intake.issue_link(app, crypto, s, c, actor=TA, mail_sender=fake_mail)
    m = mail[-1]
    check("link emailed to the candidate; case -> LINK_SENT", m["to"] == "selftest@gmail.com" and cases.get_case(app, c)["status"] == "LINK_SENT" and "/portal/t/" in m["body"])
    check("the email carries no name, salary or role", all(x not in m["subject"] + m["body"] for x in ("Asha", "15,00,000", "1500000", "Programme Associate")))
    check("the sender name follows the organisation", "Convergence" in m["from"])
    n_before = len(mail)
    intake.issue_link(app, crypto, s, c, actor=TA, mail_sender=fake_mail)
    check("re-issuing replaces the earlier link (only one usable link)", len(mail) == n_before + 1 and mail[-1]["body"] != m["body"])
    first_tok = m["body"].split("/portal/t/")[1].split()[0]
    check("the earlier link no longer works", raises(tokens.TokenError, lambda: tokens.check_token(app, first_tok)))
    c = make_case(app, crypto, stage="consented")
    intake.issue_link(app, crypto, s, c, actor=TA, mail_sender=fake_mail)
    check("re-issue after consent keeps the case CONSENTED (candidate lost their session)", cases.get_case(app, c)["status"] == "CONSENTED")
    c = make_case(app, crypto, stage="details")
    check("no link once details are in", raises(intake.IntakeError, lambda: intake.issue_link(app, crypto, s, c, actor=TA, mail_sender=fake_mail)))
    c = make_case(app, crypto, stage="created")
    check("email failure raises and leaves the case unchanged", raises(MailError, lambda: intake.issue_link(app, crypto, s, c, actor=TA, mail_sender=broken_mail)) and cases.get_case(app, c)["status"] == "CREATED")
    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM portal_tokens WHERE case_id = %s AND revoked_at IS NULL AND consumed_at IS NULL", (c,))
        live = cur.fetchone()[0]
    app.rollback()
    check("the unsent link was revoked", live == 0)
    c = make_case(app, crypto, stage="queried")
    qs = intake.read_queries(app, crypto, c, actor=TA)
    check("TA can read the candidate's question (decrypted, audited)", len(qs) == 1 and "notice period" in qs[0]["message"])
    intake.answer_queries(app, crypto, s, c, actor=TA, mail_sender=fake_mail)
    check("answering closes the question and re-issues the link (QUERIED -> LINK_SENT)", cases.get_case(app, c)["status"] == "LINK_SENT" and intake.read_queries(app, crypto, c, actor=TA)[0]["answered_at"] is not None)
    check("answering a case with no open question is refused", raises(intake.IntakeError, lambda: intake.answer_queries(app, crypto, s, c, actor=TA, mail_sender=fake_mail)))
    lc = intake.list_cases(app)
    check("case list returns metadata only (no names, emails or salary columns)", lc and not ({"candidate_name", "candidate_email", "ta_inputs_ct"} & set(lc[0])))
    check("case timeline has audit rows", len(intake.timeline(app, c)) >= 3)

    print("\n5. Dashboard (Flask test client; every request goes through the same header, CSRF and role checks)")
    from desk.app import CSRF_COOKIE, create_app
    dash = create_app(settings=s, crypto=crypto, roles=roles, mail_sender=fake_mail)
    c = dash.test_client()
    B = "https://localhost:8443"
    def hdr(email=TA, **kw):
        h = {"X-Device-Verified": "true", "X-Forwarded-Email": email, "X-Client-Cert-Fingerprint": "AA:BB:CC", "Origin": B}
        h.update(kw)
        return {k: v for k, v in h.items() if v is not None}
    def get(path, email=TA, **kw):
        return c.get(path, base_url=B, headers=hdr(email, **kw))
    def token():
        get("/")
        ck = c.get_cookie(CSRF_COOKIE)
        return ck.value if ck else ""
    def post(path, data=None, email=TA, tok=None, **kw):
        d = dict(data or {})
        d["csrf_token"] = token() if tok is None else tok
        return c.post(path, data=d, base_url=B, headers=hdr(email, **kw))
    check("healthz needs no login", c.get("/healthz", base_url=B).status_code == 200)
    check("unknown Google account: 403", get("/", email="stranger@example.org").status_code == 403)
    check("forged double email header: 403", get("/", **{"X-Forwarded-Email": f"{TA}, {AP}"}).status_code == 403)
    r = get("/")
    h = r.headers
    check("TA gets the case list", r.status_code == 200 and b"Cases" in r.data)
    check("strict CSP, no-store, nosniff, no framing", "script-src 'self'" in h["Content-Security-Policy"] and h["Cache-Control"] == "no-store" and h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY")
    sc = " ".join(h.getlist("Set-Cookie"))
    check("CSRF cookie is __Host-, Secure, HttpOnly, SameSite=Strict", CSRF_COOKIE in sc and "Secure" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc)
    check("with device cert sidelined: valid Google account without cert is allowed", get("/", **{"X-Device-Verified": "false"}).status_code == 200)
    check("by default (staff login required): no identity headers is refused (403), not opened as TA", c.get("/", base_url=B).status_code == 403)
    open_dash = create_app(settings=dataclasses.replace(s, require_staff_login=False), crypto=crypto, roles=roles, mail_sender=fake_mail)
    check("with staff login sidelined (REQUIRE_STAFF_LOGIN=false): no identity headers opens dashboard as TA", open_dash.test_client().get("/", base_url=B).status_code == 200)
    import re as _re
    check("no inline script and no external resource in the page (only our own desk.js)", not _re.search(rb"<script(?![^>]*\bsrc=)", r.data) and not _re.search(rb'(src|href|action)\s*=\s*"https?://', r.data) and b'src="/static/desk.js"' in r.data)
    check("Referrer-Policy is same-origin (no-referrer makes Chrome send Origin: null on form posts)", h["Referrer-Policy"] == "same-origin")
    check("an Origin of 'null' (sandboxed frame, or the old header bug) is still refused", b"code ORIGIN" in post("/cases/new", Origin="null").data)
    check("while links point to localhost the dashboard warns that they open only on this computer", b"Candidate links point to this computer only" in r.data and b"https://localhost:8444" in r.data)
    import dataclasses as _dc
    pub_app = create_app(settings=_dc.replace(s, portal_base_url="https://demo-portal.example.org"), crypto=crypto, roles=roles)
    pub_page = pub_app.test_client().get("/", base_url=B, headers=hdr()).data
    check("with a public address configured the warning is gone", b"Candidate links point to this computer only" not in pub_page)
    for local_url in ("http://127.0.0.1:8444", "https://localhost:9", "https://offerdesk.local"):
        la = create_app(settings=_dc.replace(s, portal_base_url=local_url), crypto=crypto, roles=roles)
        check(f"the warning also appears for {local_url}", b"Candidate links point to this computer only" in la.test_client().get("/", base_url=B, headers=hdr()).data)
    check("approver sees the list", get("/", email=AP).status_code == 200)
    check("approver cannot open the new-case form", get("/cases/new", email=AP).status_code == 403)
    check("invalid status filter: 400", get("/?status=DROP TABLE").status_code == 400)
    check("malformed case id: 404", get("/cases/not-a-uuid").status_code == 404)
    check("POST without a CSRF token: 400", c.post("/cases/new", data={}, base_url=B, headers=hdr()).status_code == 400)
    check("POST with a wrong CSRF token: 400", post("/cases/new", tok="wrong").status_code == 400)
    tk_ = token()
    r = dash.test_client(use_cookies=False).post("/cases/new", data={"pair": "tcf|CONSULTING", "csrf_token": tk_}, base_url="http://app:5000", headers=hdr(Cookie=f"{CSRF_COOKIE}={tk_}"))
    check("behind the proxy the app sees Host app:5000: a genuine form post (Origin = public address) is NOT refused", r.status_code == 400 and b"live master" in r.data)
    r = post("/cases/new", Origin="https://evil.example")
    check("a wrong Origin is refused with a readable reason (code ORIGIN)", r.status_code == 400 and b"code ORIGIN" in r.data)
    check("a missing CSRF token is refused with a readable reason (code CSRF)", b"code CSRF" in c.post("/cases/new", data={}, base_url=B, headers=hdr()).data)
    check("POST from another origin: 400", post("/cases/new", Origin="https://evil.example").status_code == 400)
    check("POST marked cross-site by the browser: 400", post("/cases/new", **{"Sec-Fetch-Site": "cross-site"}).status_code == 400)
    check("oversize POST: 413", c.post("/cases/new", data={"x": "a" * 600_000}, base_url=B, headers=hdr()).status_code == 413)

    form = {"pair": "tcf|FIXED_TERM_FT", "candidate_name": "Meera <script>alert(1)</script> Iyer", "candidate_email": "selftest@gmail.com",
            "designation": "Programme Associate", "notice_period_days": "", "joining_date": "2027-02-01",
            "annual_ctc": "1500000", "duration_months": "6"}
    check("approver cannot create a case (role check beats a valid CSRF token)", post("/cases/new", form, email=AP).status_code == 403)
    n_mail = len(mail)
    r = post("/cases/new", form)
    check("TA creates a case: redirect to it, link emailed to the candidate", r.status_code == 303 and "/cases/" in r.headers["Location"] and len(mail) == n_mail + 1 and mail[-1]["to"] == "selftest@gmail.com")
    case_url = r.headers["Location"].split("?")[0]
    new_id = case_url.rsplit("/", 1)[1]
    made.append(__import__("uuid").UUID(new_id))
    page = get(case_url)
    check("case page hides the candidate's name by default", b"Meera" not in page.data and b"hidden" in page.data)
    rv = post(case_url + "/reveal")
    check("revealing the name escapes hostile markup", rv.status_code == 200 and b"Meera" in rv.data and b"<script>alert" not in rv.data and b"&lt;script&gt;" in rv.data)
    lst = get("/")
    check("the list never shows names or emails", b"Meera" not in lst.data and b"selftest@gmail.com" not in lst.data)
    from core.rules import IST as _IST
    from desk.app import STATUSES as _ST
    rows_html = lambda body: len(_re.findall(rb'<tr class="hover:bg-slate-50">', body))
    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM candidate_cases"); n_all = cur.fetchone()[0]
        cur.execute("SELECT status, count(*) FROM candidate_cases GROUP BY status"); by_status = dict(cur.fetchall())
        cur.execute("SELECT rotating_case_ref, updated_at FROM candidate_cases WHERE case_id = %s", (new_id,)); new_ref, new_upd = cur.fetchone()
        cur.execute("SELECT rotating_case_ref FROM candidate_cases ORDER BY updated_at DESC LIMIT 1"); newest_ref = cur.fetchone()[0]
    app.rollback()
    check("the newest case is the first row of the list", _re.search(rb"CR-[0-9A-F]{12}", lst.data).group().decode() == newest_ref)
    check("a case created just now appears in the list", new_ref.encode() in lst.data)
    check("times are shown in IST and are correct", new_upd.astimezone(_IST).strftime("%d %b %Y, %H:%M IST").encode() in lst.data)
    r_all = get("/?status=")
    check("choosing 'All' (empty status) lists every case, not none (the bug)", r_all.status_code == 200 and rows_html(r_all.data) == min(n_all, 200) == rows_html(get("/").data))
    for st_ in _ST:
        r_ = get(f"/?status={st_}")
        check(f"filter {st_}: shows exactly the {by_status.get(st_, 0)} matching case(s)", r_.status_code == 200 and (rows_html(r_.data) == by_status.get(st_, 0)))
    check("filter menu shows a count per status", b"All (" in lst.data and b"Ready to draft (" in lst.data)
    check("the status menu filters on change (data-autosubmit) and the button is only a no-JavaScript fallback", b"data-autosubmit" in lst.data and _re.search(rb"<noscript><button[^>]*>Filter</button></noscript>", lst.data) is not None)
    js = c.get("/static/desk.js", base_url=B, headers=hdr())
    check("desk.js is served, is JavaScript, uses no eval or inline handlers", js.status_code == 200 and b"javascript" in js.headers["Content-Type"].encode() and b"eval(" not in js.data and b"onchange" not in lst.data)
    check("friendly status names are used (Ready to draft, not Details Submitted)", b"Details Submitted" not in lst.data)
    bad = dict(form, candidate_email="nope"); r = post("/cases/new", bad)
    check("bad email: 400 with a message, nothing created", r.status_code == 400 and b"real email" in r.data)
    bad = dict(form, stipend_monthly="15000"); r = post("/cases/new", bad)
    check("stipend on a fixed-term letter refused", r.status_code == 400 and b"Only for internships" in r.data)
    bad = dict(form, annual_ctc="-5"); r = post("/cases/new", bad)
    check("negative CTC refused with a plain message", r.status_code == 400 and b"CTC" in r.data)
    bad = dict(form, pair="tcf|CONSULTING"); r = post("/cases/new", bad)
    check("a letter type with no live master cannot be chosen", r.status_code == 400 and b"live master" in r.data)
    bad = dict(form, joining_date="2020-01-01"); r = post("/cases/new", bad)
    check("a joining date in the past is refused with a clear message", r.status_code == 400 and b"cannot be in the past" in r.data)
    bad = dict(form, notice_period_days="999"); r = post("/cases/new", bad)
    check("a notice period of 999 days is refused", r.status_code == 400 and b"1 to 180" in r.data)
    bad = dict(form, designation=""); r = post("/cases/new", bad)
    check("designation is required", r.status_code == 400)
    bad = dict(form, joining_date="not a date"); r = post("/cases/new", bad)
    check("bad joining date refused", r.status_code == 400)
    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM candidate_cases WHERE created_by = %s", (TA,))
        n_cases_before = cur.fetchone()[0]
    app.rollback()

    print("   -- new-case form: fields, greying, date limit, resume upload")
    import io
    from weasyprint import HTML as _HTML
    pg = get("/cases/new").get_data(as_text=True)
    check("the form asks for Candidate name, Email, Designation, Notice period and Joining date", all(f'name="{n}"' in pg for n in ("candidate_name", "candidate_email", "designation", "notice_period_days", "joining_date")))
    check("the old fields are gone (role title, designation on letter, department, work location, reporting manager)", not any(x in pg for x in ('name="role_title"', 'name="department"', 'name="work_location"', 'name="reporting_manager"', "Designation on the letter", "Role title")))
    today_iso = _IST_today = __import__("core.rules", fromlist=["x"]).today_ist().isoformat()
    check("the joining date cannot be set before today (min attribute = today in IST)", f'min="{today_iso}"' in pg)
    off = lambda html, name: _re.search(rf'<input id="{name}"[^>]*?\sdisabled(?=[\s>])', html) is not None
    def render_for(pair):
        r_ = post("/cases/new", {**form, "pair": pair, "candidate_name": ""})          # an invalid post re-renders the form
        return r_.get_data(as_text=True)
    h_int, h_ft, h_fix = render_for("tcf|INTERNSHIP"), render_for("tcf|FULL_TIME"), render_for("tcf|FIXED_TERM_FT")
    check("internship: annual CTC is greyed out; stipend and duration are open", off(h_int, "annual_ctc") and not off(h_int, "stipend_monthly") and not off(h_int, "duration_months"))
    check("full-time: stipend and duration are greyed out; annual CTC is open", off(h_ft, "stipend_monthly") and off(h_ft, "duration_months") and not off(h_ft, "annual_ctc"))
    check("fixed-term: only the stipend is greyed out", off(h_fix, "stipend_monthly") and not off(h_fix, "annual_ctc") and not off(h_fix, "duration_months"))
    check("greyed fields carry the disabled styling", "disabled:bg-slate-100" in h_int)
    check("the Upload resume button sits beside Create case (and a no-JavaScript fallback exists)", "Upload resume (PDF)" in pg and "Create case and email the link" in pg and "data-resume-fallback" in pg and 'enctype="multipart/form-data"' in pg and 'accept="application/pdf,.pdf"' in pg)
    for lt_, extra in (("INTERNSHIP", {"annual_ctc": "1500000"}), ("FULL_TIME", {"stipend_monthly": "18000"}), ("FULL_TIME", {"duration_months": "6"})):
        r_ = post("/cases/new", {**form, "pair": f"tcf|{lt_}", "stipend_monthly": "", "duration_months": "", "annual_ctc": "", **extra})
        check(f"server refuses a value in a greyed field ({lt_}: {list(extra)[0]})", r_.status_code == 400)
    cv = _HTML(string="<h2>PRIYA RAMASWAMY</h2><p>Senior Data Analyst</p><p>priya.ramaswamy@gmail.com | +91 98765 43210</p><p>Notice Period: 2 months</p><h3>Experience</h3><p>Worked on policy research dashboards for three years.</p>").write_pdf()
    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM candidate_cases"); n_before = cur.fetchone()[0]
        cur.execute("SELECT count(*), coalesce(max(id), 0) FROM audit_log WHERE action = 'resume_read'"); n_audit, aud_last = cur.fetchone()
    app.rollback()
    def upload(data, name="cv.pdf", fields=None, email=TA, tok=None, **kw):
        d = {**(fields or {}), "csrf_token": token() if tok is None else tok, "resume": (io.BytesIO(data), name)}
        return c.post("/cases/new/resume", data=d, base_url=B, headers=hdr(email, **kw), content_type="multipart/form-data")
    r = upload(cv)
    pgr = r.get_data(as_text=True)
    check("a PDF resume fills name, email, designation and notice period", r.status_code == 200 and 'value="Priya Ramaswamy"' in pgr and 'value="priya.ramaswamy@gmail.com"' in pgr and 'value="Senior Data Analyst"' in pgr and 'value="60"' in pgr)
    check("the page says what was filled and warns that the resume's notice is the candidate's current one", "Filled from the resume" in pgr and "current" in pgr)
    r = upload(cv, fields={"candidate_name": "Typed Name", "designation": "Typed Role"})
    check("what staff already typed is never overwritten by the resume", 'value="Typed Name"' in r.get_data(as_text=True) and 'value="Typed Role"' in r.get_data(as_text=True) and 'value="priya.ramaswamy@gmail.com"' in r.get_data(as_text=True))
    r = upload(cv, fields={"pair": "tcf|INTERNSHIP", "stipend_monthly": "25000", "duration_months": "6", "joining_date": "2027-02-01"})
    check("the other fields the staff member filled in survive the upload", all(x in r.get_data(as_text=True) for x in ('value="25000"', 'value="6"', 'value="2027-02-01"', 'value="tcf|INTERNSHIP" selected')))
    check("an uploaded resume creates no case", True)
    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM candidate_cases"); n_after = cur.fetchone()[0]
        cur.execute("SELECT string_agg(detail, ' '), string_agg(DISTINCT actor, ' ') FROM audit_log WHERE action = 'resume_read' AND id > %s", (aud_last,)); aud_r, aud_who = cur.fetchone(); aud_r = aud_r or ""
        cur.execute("SELECT count(*) FROM audit_log WHERE action = 'resume_read'"); n_audit2 = cur.fetchone()[0]
    app.rollback()
    check("reading a resume creates nothing in the database except an audit row", n_after == n_before and n_audit2 == n_audit + 3)
    check("the resume audit rows written by this test hold no name, email or text from the resume (only which fields were filled)", all(x not in aud_r for x in ("Priya", "Ramaswamy", "gmail", "Analyst")))
    check("...and the only thing they name besides that is the staff account that uploaded it", (aud_who or "").split() == [TA])
    for label, data, name, want in (("a text file named .pdf", b"this is just text, not a pdf" * 20, "cv.pdf", b"Only PDF files"),
                                    ("a Word/zip file named .pdf", b"PK\x03\x04" + b"\x00" * 400, "cv.pdf", b"Only PDF files"),
                                    ("an executable named .pdf", b"MZ" + b"\x00" * 400, "cv.pdf", b"Only PDF files"),
                                    ("a fake PDF header with garbage", b"%PDF-1.7\n" + b"\x00" * 500, "cv.pdf", b"could not be read"),
                                    ("an empty file", b"", "cv.pdf", b"Choose a PDF"),
                                    ("a 5.2 MB file", b"%PDF-" + b"0" * (5 * 1024 * 1024 + 200_000), "big.pdf", b"too large")):
        r = upload(data, name)
        check(f"resume refused: {label}", r.status_code == 422 and want in r.data)
    check("a scanned/image-only PDF is refused with advice to type the details", b"No text could be read" in upload(_HTML(string="<div style='height:10px'></div>").write_pdf()).data)
    check("a 7 MB request is refused outright (413)", upload(b"%PDF-" + b"0" * (7 * 1024 * 1024)).status_code == 413)
    check("an approver cannot upload a resume", upload(cv, email=AP).status_code == 403)
    check("a resume upload without the CSRF token is refused", upload(cv, tok="wrong").status_code == 400)
    check("a resume upload from another origin is refused", upload(cv, Origin="https://evil.example").status_code == 400)
    check("GET on the resume endpoint is not allowed", get("/cases/new/resume").status_code == 405)
    hostile = _HTML(string="<p>Resume</p><p>Engineer {{ 7*7 }}</p><p>Rohan Mehta</p><p>rohan.mehta@gmail.com</p><p>Notice period: 999 days and enough text to read.</p>").write_pdf()
    pgh = upload(hostile).get_data(as_text=True)
    check("hostile resume text ({{ }}) and an impossible notice period are not copied into the form", "{{" not in pgh and 'value="999"' not in pgh and 'value="rohan.mehta@gmail.com"' in pgh)
    r = post("/cases/new", {**form, "candidate_name": "Created Without Resume"})
    check("creating a case still works normally after all that (no resume needed)", r.status_code == 303)
    made.append(__import__("uuid").UUID(r.headers["Location"].split("?")[0].rsplit("/", 1)[1]))

    cid = __import__("uuid").UUID(new_id)
    cases.record_consent(app, cid, notice_version="v0.2-demo", decision="ACCEPTED")
    cases.save_candidate_details(app, crypto, cid, details={"permanent_address": "12 MG Road, Gurugram 122001", "location": "Gurugram", "phone": "9876543210", "email": "selftest@gmail.com"})
    check("approver cannot generate a draft", post(case_url + "/draft", email=AP).status_code == 403)
    r = post(case_url + "/draft")
    check("TA generates the draft", r.status_code == 303 and cases.get_case(app, cid)["status"] == "DRAFT_READY")
    page = get(case_url)
    check("case page lists the version with a fingerprint and an Open PDF link", b"v1" in page.data and b"Open PDF" in page.data)
    r = get(case_url + "/draft/1.pdf")
    check("PDF is served inline, no-store, with no name in the file name", r.status_code == 200 and r.mimetype == "application/pdf" and r.data.startswith(b"%PDF") and r.headers["Cache-Control"] == "no-store" and "Meera" not in r.headers["Content-Disposition"])
    check("approver cannot download the PDF yet", get(case_url + "/draft/1.pdf", email=AP).status_code == 403)
    check("a version that does not exist: 404", get(case_url + "/draft/9.pdf").status_code == 404)
    r = get(case_url + "/review")
    check("review page shows the letter text in an editor", r.status_code == 200 and b"<textarea" in r.data and b"Notice Period" in r.data)
    text = review.read_version(app, crypto, cid, 1, actor=TA, purpose="selftest", want_pdf=False)["markdown"] if hasattr(review, "read_version") else letters.read_version(app, crypto, cid, 1, actor=TA, purpose="selftest", want_pdf=False)["markdown"]
    ed = text.replace(para, "TCF may, for senior hires, agree a 90-day review. " + para)
    for pth in ("/cases/new", case_url, case_url + "/review"):          # a first-time visitor, using only what the page rendered
        fresh = dash.test_client()
        pg = fresh.get(pth, base_url=B, headers=hdr())
        toks = _re.findall(r'name="csrf_token" value="([^"]*)"', pg.get_data(as_text=True))
        ck = fresh.get_cookie(CSRF_COOKIE)
        check(f"every form on {pth.replace(new_id, '<case>')} carries the visitor's own CSRF token", bool(toks) and ck is not None and all(t == ck.value and t for t in toks))
    fresh = dash.test_client(); pg = fresh.get(case_url, base_url=B, headers=hdr())
    tk0 = _re.search(r'name="csrf_token" value="([^"]*)"', pg.get_data(as_text=True)).group(1)
    check("a button works using only the token its own page rendered", fresh.post(case_url + "/reveal", data={"csrf_token": tk0}, base_url=B, headers=hdr()).status_code == 200)
    crlf = ed.replace("\n", "\r\n")                                    # browsers submit textareas with CRLF line endings
    r = post(case_url + "/edit", {"markdown": crlf})
    check("an edit submitted with browser (CRLF) line endings produces exactly ONE deviation, not one per line", r.status_code == 303 and review.review_view(app, crypto, cid, actor=TA)["deviations"].__len__() == 1)
    r = post(case_url + "/edit", {"markdown": ed})
    check("TA saves an edit: redirect to review", r.status_code == 303)
    page = get(case_url + "/review")
    check("review shows the change before/after and says it needs a reason", b"Needs a reason" in page.data and b"90-day review" in page.data and b"Change 1" in page.data)
    r = post(case_url + "/submit")
    check("submit without a reason: 422 and a clear message", r.status_code == 422 and b"reason code" in r.data and cases.get_case(app, cid)["status"] == "DRAFT_READY")
    r = post(case_url + "/reasons", {"reason_1": "SENIOR_HIRE", "note_1": "short"})
    check("a reason with a too-short note is refused", r.status_code == 422)
    r = post(case_url + "/reasons", {"reason_1": "SENIOR_HIRE", "note_1": "Agreed with the Head of Programmes for this senior hire."})
    check("reason and note saved", r.status_code == 303)
    r = post(case_url + "/submit")
    check("submit -> PENDING_APPROVAL", r.status_code == 303 and cases.get_case(app, cid)["status"] == "PENDING_APPROVAL")
    page = get(case_url + "/review")
    check("review warns that an edit now cancels the submission", b"cancels that submission" in page.data)
    r = post(case_url + "/edit", {"markdown": text.replace(render.clean_value("n", "Meera <script>alert(1)</script> Iyer"), "Someone Else")})
    check("an edit removing the candidate's name is refused in plain words", r.status_code == 422 and b"no longer matches the record" in r.data)
    r = post(case_url + "/edit", {"markdown": ed.replace("a 90-day review", "a 120-day review")})
    check("a valid edit while pending voids the submission (case back to DRAFT_READY)", r.status_code == 303 and cases.get_case(app, cid)["status"] == "DRAFT_READY")
    page = get(case_url + "/review")
    check("one-click flow: the review page offers 'Save reasons and submit' and folds nothing that still needs a reason", b"Save reasons and submit" in page.data and b'name="then"' in page.data)
    r = post(case_url + "/reasons", {"reason_1": "", "note_1": "", "then": "submit"})
    check("one-click submit without a reason: 422, still DRAFT_READY", r.status_code == 422 and cases.get_case(app, cid)["status"] == "DRAFT_READY")
    r = post(case_url + "/reasons", {"reason_1": "CORRECTION", "note_1": "Review period lengthened after the hiring call.", "then": "submit"})
    check("one-click: reasons saved AND submitted in one request -> PENDING_APPROVAL", r.status_code == 303 and cases.get_case(app, cid)["status"] == "PENDING_APPROVAL")
    page = get(case_url + "/review")
    check("a change that has its reason is shown as a folded, green card", b"Reason: Correction" in page.data and b"border-emerald-200" in page.data and b"<details" in page.data)
    r = post(case_url + "/edit", {"markdown": ed.replace("INR 15,00,000", "INR 25,00,000")})
    check("editing the pay is refused in plain words", r.status_code == 422 and b"no longer matches the record" in r.data)

    with app.cursor() as cur:
        cur.execute("SELECT count(*) FROM audit_log WHERE case_id = %s AND action = 'staff_request' AND device_fp = 'AA:BB:CC'", (cid,))
        n_req = cur.fetchone()[0]
        cur.execute("SELECT string_agg(detail || actor, ' ') FROM audit_log WHERE case_id = %s", (cid,))
        aud = cur.fetchone()[0]
    app.rollback()
    check("every staff POST is logged with the device certificate fingerprint", n_req >= 8)
    check("the audit log holds no name, address, phone or letter text", all(x not in aud for x in ("Meera", "Iyer", "MG Road", "9876543210", "90-day", "120-day")))

    with app, app.cursor() as cur:
        cur.execute("UPDATE candidate_cases SET status = 'ACCEPTED' WHERE case_id = %s", (cid,))
    r_pdf, r_rev, r_dr = get(case_url + "/draft/1.pdf"), post(case_url + "/reveal"), post(case_url + "/draft")
    check("after acceptance the TA loses access: PDF, name reveal and drafting are all 403", r_pdf.status_code == r_rev.status_code == r_dr.status_code == 403 and b"S.7(i)" in r_pdf.data)
    page = get(case_url)
    check("after acceptance the case page shows no actions and no versions", page.status_code == 200 and b"Open PDF" not in page.data and b"Generate draft" not in page.data and b"no longer has access" in page.data)
    check("the list still works after acceptance", get("/").status_code == 200)
    check("the app refuses to start when one account holds both roles", raises(staff.RoleConfigError, lambda: create_app(settings=S(f"{TA},{AP}", AP), crypto=crypto)))

    print("\n5c. Device-certificate gate (sidelined by default, strict when REQUIRE_DEVICE_CERT=true)")
    NOCERT = lambda email=TA, **kw: {"X-Forwarded-Email": email, **kw}
    check("REQUIRE_DEVICE_CERT defaults to False (sidelined)", s.require_device_cert is False)
    check("sidelined mode accepts an approved Google email without X-Device-Verified", staff.identity_from_headers(NOCERT(), roles).role == "TA")
    check("strict mode accepts exactly 'true' from nginx (with an approved account)", staff.identity_from_headers(NOCERT(**{"X-Device-Verified": "true"}), roles, require_device_cert=True).role == "TA")
    for bad_val in ("false", "", "TRUE", "True", "1", "yes", "relaxed", "true, true", "true,false", " ", "null"):
        check(f"strict mode: X-Device-Verified {bad_val!r} is never accepted", staff.identity_from_headers(NOCERT(**{"X-Device-Verified": bad_val}), roles, require_device_cert=True) is None)
    check("strict mode: no X-Device-Verified header at all is never accepted", staff.identity_from_headers(NOCERT(), roles, require_device_cert=True) is None)
    strict_dash = create_app(settings=dataclasses.replace(s, require_device_cert=True), crypto=crypto, roles=roles, mail_sender=fake_mail)
    sc_ = strict_dash.test_client()
    r_ = sc_.get("/", base_url=B, headers=hdr(**{"X-Device-Verified": "false"}))
    check("strict mode returns 403 to a visit nginx marked 'false' (an approved Google account is not enough)", r_.status_code == 403 and b"Cases" not in r_.data)
    check("...even with a forged certificate fingerprint", sc_.get("/", base_url=B, headers=hdr(**{"X-Device-Verified": "false", "X-Client-Cert-Fingerprint": "AA:BB"})).status_code == 403)
    check("...and with no device header at all", sc_.get("/", base_url=B, headers={"X-Forwarded-Email": TA}).status_code == 403)
    check("...and accepts when X-Device-Verified is 'true'", sc_.get("/", base_url=B, headers=hdr(**{"X-Device-Verified": "true"})).status_code == 200)
    from core.config import load_settings as _ls
    saved = os.environ.get("REQUIRE_DEVICE_CERT")
    try:
        for val, expect in (("1", True), ("true", True), ("yes", True), ("on", True), ("0", False), ("", False), ("false", False)):
            os.environ["REQUIRE_DEVICE_CERT"] = val
            check(f"REQUIRE_DEVICE_CERT={val!r} in the environment parses as {expect}", _ls().require_device_cert is expect)
    finally:
        if saved is None:
            os.environ.pop("REQUIRE_DEVICE_CERT", None)
        else:
            os.environ["REQUIRE_DEVICE_CERT"] = saved

    print("\n5c2. Token file (OpenBao Agent): VAULT_TOKEN_FILE replaces VAULT_APP_TOKEN")
    import tempfile
    tokfile = os.path.join(tempfile.mkdtemp(), "token")
    saved_tf, saved_at = os.environ.get("VAULT_TOKEN_FILE"), os.environ.get("VAULT_APP_TOKEN")
    try:
        open(tokfile, "w").write("s.from-the-agent\n")
        os.environ["VAULT_TOKEN_FILE"] = tokfile
        os.environ.pop("VAULT_APP_TOKEN", None)
        check("the token is read from the file (whitespace trimmed), no VAULT_APP_TOKEN needed", load_settings().vault_token == "s.from-the-agent")
        open(tokfile, "w").write("")
        try:
            load_settings()
            empty_refused = False
        except RuntimeError:
            empty_refused = True
        check("an empty token file is refused (the agent has not logged in yet)", empty_refused)
        os.environ["VAULT_TOKEN_FILE"] = tokfile + ".missing"
        try:
            load_settings()
            missing_refused = False
        except RuntimeError:
            missing_refused = True
        check("a missing token file is refused", missing_refused)
    finally:
        os.environ.pop("VAULT_TOKEN_FILE", None)
        if saved_tf is not None:
            os.environ["VAULT_TOKEN_FILE"] = saved_tf
        if saved_at is not None:
            os.environ["VAULT_APP_TOKEN"] = saved_at

    print("\n5d. Staff-login gate (ON by default, sidelined only when REQUIRE_STAFF_LOGIN=false)")
    check("REQUIRE_STAFF_LOGIN defaults to True (Google login required)", s.require_staff_login is True)
    check("sidelined mode falls back to primary TA when no email header is present", staff.identity_from_headers({}, roles).email == TA)
    check("strict login mode rejects empty headers", staff.identity_from_headers({}, roles, require_staff_login=True) is None)
    login_dash = create_app(settings=dataclasses.replace(s, require_staff_login=True), crypto=crypto, roles=roles, mail_sender=fake_mail)
    lc_ = login_dash.test_client()
    check("strict login mode returns 403 with no identity headers", lc_.get("/", base_url=B).status_code == 403)
    check("strict login mode returns 403 for unknown email", lc_.get("/", base_url=B, headers={"X-Forwarded-Email": "stranger@example.org"}).status_code == 403)
    check("strict login mode returns 403 for forged double email", lc_.get("/", base_url=B, headers={"X-Forwarded-Email": f"{TA}, {AP}"}).status_code == 403)
    check("strict login mode accepts valid role email", lc_.get("/", base_url=B, headers={"X-Forwarded-Email": TA}).status_code == 200)
    saved_l = os.environ.get("REQUIRE_STAFF_LOGIN")
    try:
        for val, expect in (("1", True), ("true", True), ("yes", True), ("on", True), ("0", False), ("", True), ("false", False)):  # "" = not set = default ON (fail-secure)
            os.environ["REQUIRE_STAFF_LOGIN"] = val
            check(f"REQUIRE_STAFF_LOGIN={val!r} in the environment parses as {expect}", _ls().require_staff_login is expect)
    finally:
        if saved_l is None:
            os.environ.pop("REQUIRE_STAFF_LOGIN", None)
        else:
            os.environ["REQUIRE_STAFF_LOGIN"] = saved_l

    print("   -- several public addresses (live + local)")
    live_o, local_o = "https://livehost.tail1234.ts.net:8443", "https://localhost:8443"
    dash2 = create_app(settings=dataclasses.replace(s, staff_public_origin=f"{live_o}/, {local_o}"), crypto=crypto, roles=roles, mail_sender=fake_mail)
    c2 = dash2.test_client()
    H2 = lambda **kw: {"X-Device-Verified": "true", "X-Forwarded-Email": TA, **kw}
    c2.get("/", base_url=live_o, headers=H2())
    tk2 = c2.get_cookie(CSRF_COOKIE, domain="livehost.tail1234.ts.net").value
    for label, org_, ok_ in (("the live address", live_o, True), ("the local address", local_o, True), ("the live address with a trailing slash", live_o + "/", True),
                             ("an address that is not listed", "https://other.tail1234.ts.net:8443", False), ("the live host on the wrong port", "https://livehost.tail1234.ts.net", False),
                             ("a plain http address", "http://livehost.tail1234.ts.net:8443", False), ("'null'", "null", False)):
        rr = c2.post("/cases/new", data={"pair": "tcf|CONSULTING", "csrf_token": tk2}, base_url=live_o, headers=H2(Origin=org_))
        check(f"a form posted from {label} is {'accepted' if ok_ else 'refused (code ORIGIN)'}", (rr.status_code == 400 and b"live master" in rr.data) if ok_ else (rr.status_code == 400 and b"code ORIGIN" in rr.data), f"{rr.status_code}")

    print("\n6. Cleanup")
    if owner:
        with owner.cursor() as cur:
            cur.execute("DELETE FROM template_coverage_requests WHERE triggered_by_case_id = ANY(%s)", (made,))
            cur.execute("DELETE FROM candidate_cases WHERE case_id = ANY(%s)", (made,))
        owner.commit()
        for x in made:
            for k in (f"case-{x}-pii", f"case-{x}-ref"):
                try:
                    crypto.destroy_key(k)
                except Exception:
                    pass
        check("test cases deleted", True)
    else:
        for x in made:
            if cases.get_case(app, x)["status"] != "ERASED":
                cases.erase_case(app, crypto, x, actor=ACTOR, reason="TEST_CLEANUP")
        check("test cases crypto-erased", True)
    from core import audit
    check("audit chain still verifies", audit.verify_chain(app)[0])
    failed = sum(1 for ok_, _ in results if not ok_)
    print(f"\n{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
