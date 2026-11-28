"""Phase 5 self-check: Rules Engine, P1 coverage, safe rendering, draft pipeline (letters with the 8 approved placeholders).
Run inside Docker:   docker compose --profile admin run --rm desk-check
Owner-only checks (tampering the database, cleanup) are skipped automatically when no owner DB password is available.
Synthetic data only; cleans up after itself."""
from __future__ import annotations

import hashlib
import importlib.util
import random
import re
import shutil
import sys
import tempfile
import traceback
from datetime import date, timedelta
from pathlib import Path

import psycopg2

from core import audit, cases, letters, render, rules
from core import templates as tpl
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app, connect_owner

ACTOR = "selftest@local"
TODAY = date(2026, 11, 23)
APPROVED = {"candidate_name", "email", "contact", "designation", "notice_period", "duration", "compensation", "date_of_issuance"}
results: list[tuple[bool, str]] = []
skipped: list[str] = []
made: list = []


def skip(name, count):
    skipped.append(f"{name} ({count} checks)")
    print(f"  SKIP  {name}: needs the owner connection ({count} check{'s' if count > 1 else ''} not run)")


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


def make_case(app, crypto, org, lt, *, name="Asha Verma", designation="Programme Associate", comp=None, dur=None, notice=None,
              joining="2027-01-04", terms_extra=None, with_terms=True, finish=True, addr="Flat 12/B, Sector 5, Noida 201301",
              phone="9876543210"):
    comp = comp or ({"stipend_monthly": 18000} if lt == "INTERNSHIP" else {"annual_ctc": 1800000})
    terms = {}
    if notice:
        terms["notice_period_days"] = notice
    if lt != "FULL_TIME":
        terms["duration_months"] = dur or (4 if lt == "INTERNSHIP" else 6)
    terms.update(terms_extra or {})
    ref = cases.create_case(app, crypto, org_id=org, letter_type=lt, role_title=designation, created_by=ACTOR,
                            candidate_name=name, candidate_email="selftest@gmail.com", comp_inputs=comp,
                            joining_date=joining, terms=terms if with_terms else None)
    made.append(ref.case_id)
    if finish:
        cases.mark_link_sent(app, ref.case_id, actor=ACTOR)
        cases.record_consent(app, ref.case_id, notice_version="v0.2-demo", decision="ACCEPTED")
        cases.save_candidate_details(app, ref.case_id and crypto if False else crypto, ref.case_id, details={
            "permanent_address": addr, "location": "Noida", "phone": phone, "email": "selftest@gmail.com"})
    return ref.case_id


def status_of(app, cid):
    return cases.get_case(app, cid)["status"]


def main() -> int:
    s = load_settings()
    app, crypto = connect_app(s), VaultTransitProvider.from_settings(s)
    owner = connect_owner(s) if s.owner_db else None
    seed_spec = importlib.util.spec_from_file_location("seed", str(Path("templates/comp_seed_data.py")))
    seed = importlib.util.module_from_spec(seed_spec); seed_spec.loader.exec_module(seed)

    print("\n1. Rules Engine")
    for key, ref_rows in seed.SAMPLE_COMP_ROWS.items():
        org = "gati" if key.startswith("GATI") else "tcf"
        ctc = int(key.split("_")[-1][:-1]) * 100000
        check(f"{key} matches your reference implementation", rules.compute_comp(org, ctc).rows == ref_rows)
    random.seed(7); bad = 0; tied = 0
    for org in ("gati", "tcf"):
        for ctc in [random.randrange(400000, 9000000) for _ in range(1500)]:
            r = rules.compute_comp(org, ctc)
            comps, tot = r.raw[:-1], r.raw[-1]
            if (sum(x["annual"] for x in comps) != tot["annual"] or tot["annual"] != ctc
                    or sum(x["monthly"] for x in comps) != tot["monthly"] or comps[-1]["annual"] < 0):
                bad += 1
            ref = (seed.calculate_comp_gati if org == "gati" else seed.calculate_comp_tcf)(ctc)
            f = lambda rows: [int(v["annual_inr"].replace(",", "")) for v in rows]
            if max(abs(a - b) for a, b in zip(f(r.rows), f(ref))) > 2:
                tied += 1
    check("3000 random CTCs: both columns sum to the agreed CTC exactly", bad == 0)
    check("3000 random CTCs: within 2 rupees of your reference (it rounds .5 ties to even, this engine half-up)", tied == 0)
    check("TCF 25,00,000 states exactly 25,00,000 (not 24,99,996)", rules.compute_comp("tcf", 2500000).rows[-1]["annual_inr"] == "25,00,000")
    check("amount in words (lakh/crore)", rules.words(1500000) == "Fifteen Lakh" and rules.words(12345678).startswith("One Crore Twenty Three Lakh"))
    check("Indian digit grouping", rules.inr(1200000) == "12,00,000" and rules.inr(999) == "999" and rules.inr(100000) == "1,00,000")
    for bad_in in (True, 1.5, -5, "12ab", "1e6", None, 0, 10**10, [1]):
        check(f"annual CTC {bad_in!r} refused", raises(rules.RuleViolation, lambda b=bad_in: rules.compute_comp("gati", b)))
    check("ESIC range (<= 21,000/month) refused", raises(rules.RuleViolation, lambda: rules.compute_comp("gati", 250000)))
    check("unknown organisation refused", raises(rules.RuleViolation, lambda: rules.compute_comp("zzz", 1500000)))
    check("outside-band CTC is allowed but flagged", rules.compute_comp("gati", 5000000).warnings == ["CTC_OUTSIDE_BANDS"])
    t = rules.fixed_term_terms
    check("fixed-term probation: GATI 6m -> 1, 12m -> 2, 60m capped 2", [t("gati", 6)["probation_months"], t("gati", 12)["probation_months"], t("gati", 60)["probation_months"]] == [1, 2, 2])
    check("duration out of range refused", raises(rules.RuleViolation, lambda: t("gati", 0)) and raises(rules.RuleViolation, lambda: t("gati", 61)))
    check("end date = joining + N months - 1 day (month-end safe)", rules.end_date(date(2027, 1, 1), 6) == date(2027, 6, 30) and rules.end_date(date(2027, 1, 31), 1) == date(2027, 2, 27))
    check("stipend tier flag", rules.compute_stipend(18000, 4).tier == "Tier 2" and rules.compute_stipend(18000, 1).warnings == ["STIPEND_OUTSIDE_TIER"])

    print("\n1b. The 8 approved placeholders (parity with your build_placeholder_values)")
    cmb = [("FULL_TIME", {"annual_ctc": 1800000}, {}), ("FULL_TIME", {"annual_ctc": 1500000}, {}),
           ("FIXED_TERM_FT", {"annual_ctc": 1200000}, {"duration_months": 12}), ("FIXED_TERM_FT", {"annual_ctc": 1500000}, {"duration_months": 1}),
           ("INTERNSHIP", {"stipend_monthly": 18000}, {"duration_months": 3}), ("INTERNSHIP", {"stipend_monthly": 25000}, {"duration_months": 6})]
    diffs = 0
    for org in ("gati", "tcf"):
        for lt, comp, terms in cmb:
            kw = {**comp, **terms}
            ref = seed.build_placeholder_values(org, lt, candidate_name="A", email="a@b.co", contact="9876543210", designation="D", date_of_issuance="25 November 2026", **kw)
            vals, meta = rules.build_values(org, lt, comp_inputs=comp, terms=terms, joining_date="2027-01-04", role_title="D", today=date(2026, 11, 25))
            diffs += any(vals[k] != ref[k] for k in ("designation", "notice_period", "duration", "compensation", "date_of_issuance"))
    check("12 combinations: notice, duration, compensation and date text identical to your reference function", diffs == 0)
    v, m = rules.build_values("tcf", "FULL_TIME", comp_inputs={"annual_ctc": 1500000}, terms={"notice_period_days": 45}, joining_date="2027-01-04", role_title="D", today=TODAY)
    check("a typed notice period replaces the policy default and is flagged", v["notice_period"] == "45 calendar days" and "NOTICE_DIFFERS_FROM_POLICY" in m["warnings"])
    v, m = rules.build_values("tcf", "FULL_TIME", comp_inputs={"annual_ctc": 1500000}, terms={}, joining_date="2027-01-04", role_title="D", today=TODAY)
    check("a blank notice period uses the policy default (TCF full-time 90) with no warning", v["notice_period"] == "90 calendar days" and "NOTICE_DIFFERS_FROM_POLICY" not in m["warnings"])
    check("full-time duration reads 'Permanent, open-ended appointment'", v["duration"] == "Permanent, open-ended appointment")
    check("1 month is singular", rules.build_values("tcf", "FIXED_TERM_FT", comp_inputs={"annual_ctc": 1500000}, terms={"duration_months": 1}, joining_date="2027-01-04", role_title="D", today=TODAY)[0]["duration"] == "1 month")
    V = lambda lt="FULL_TIME", comp=None, terms=None, joining="2027-01-04", des="Programme Associate", org="tcf": rules.validate_case_inputs(
        org, lt, comp if comp is not None else {"annual_ctc": 1500000}, terms or {}, joining, des, today=TODAY)
    check("joining date today is allowed", V(joining="2026-11-23")[0]["notice_period_days"] == 90)
    check("joining date in the past is refused", raises(rules.RuleViolation, lambda: V(joining="2026-11-22")))
    check("joining date four years ahead is refused (typo guard)", raises(rules.RuleViolation, lambda: V(joining="2030-12-01")))
    check("designation required", raises(rules.RuleViolation, lambda: V(des="  ")))
    check("notice period 0, 181 and 'abc' refused", all(raises(rules.RuleViolation, lambda n=n: V(terms={"notice_period_days": n})) for n in (0, 181, "abc")))
    check("a stipend on a full-time letter is refused", raises(rules.RuleViolation, lambda: V(comp={"annual_ctc": 1500000, "stipend_monthly": 18000})))
    check("an annual CTC on an internship is refused", raises(rules.RuleViolation, lambda: V("INTERNSHIP", {"annual_ctc": 1500000, "stipend_monthly": 18000}, {"duration_months": 3})))
    check("a duration on a full-time letter is refused", raises(rules.RuleViolation, lambda: V(terms={"duration_months": 6})))
    check("the old fields (department, location, manager) are no longer accepted", raises(rules.RuleViolation, lambda: V(terms={"department": "X"})))

    print("\n2. Template masters and P1")
    for org in ("gati", "tcf"):
        for lt in ("FULL_TIME", "FIXED_TERM_FT", "INTERNSHIP"):
            m = tpl.resolve_live_master(app, org, lt)
            check(f"{org} x {lt}: LIVE master found, hash verified, exactly the 8 approved tokens", m.scalar_tokens == APPROVED and not m.uses_table)
    check("template tag allow-list rejects {% include %}", raises(tpl.TemplateSyntaxError, lambda: tpl.scan("{% include 'x' %}")))
    check("template allow-list rejects {{ 7*7 }} and filters", raises(tpl.TemplateSyntaxError, lambda: tpl.scan("{{ 7*7 }}")) and raises(tpl.TemplateSyntaxError, lambda: tpl.scan("{{ a|upper }}")))
    check("template comments refused", raises(tpl.TemplateSyntaxError, lambda: tpl.scan("{# x #}")))
    check("unknown token refused", raises(tpl.TemplateSyntaxError, lambda: tpl.scan("{{ nope }}", {"candidate_name"})))
    check("storage path traversal refused", raises(tpl.TemplateIntegrityError, lambda: tpl._resolve_path("templates/../.env", tpl.TEMPLATE_ROOT)))
    check("absolute / odd storage paths refused", raises(tpl.TemplateIntegrityError, lambda: tpl._resolve_path("/etc/passwd", tpl.TEMPLATE_ROOT)))
    with app.cursor() as cur:
        cur.execute("SELECT org_id, letter_type, count(*), min(status), max(status) FROM template_masters GROUP BY 1, 2 ORDER BY 1, 2")
        per = cur.fetchall()
    app.rollback()
    check("exactly one master per organisation and letter type, and it is LIVE (only the owner's new templates remain)", len(per) == 6 and all(r[2] == 1 and r[3] == r[4] == "LIVE" for r in per), str(per))
    bad_rows = [r for r in tpl.verify_masters(app) if r["state"] != "OK"]
    check("every master row matches its file", not bad_rows,
          "; ".join(f"{r['storage_path']} v{r['version_num']} {r['status']} {r['state']}" for r in bad_rows[:6]) + "  -> run: docker compose run --rm desk python -m scripts.check_templates")
    tmp_c = Path(tempfile.mkdtemp()); (tmp_c / "templates").mkdir()
    cin_text = "# X\n**CIN:** U00000DL2026NPL000002\nDear {{ candidate_name }}\n"
    (tmp_c / "templates" / "FULL_TIME_GATI_v9.md").write_text(cin_text, encoding="utf-8")
    check("a master with a hard-typed CIN is refused", raises(tpl.TemplateSyntaxError, lambda: tpl.load_master(
        {"storage_path": "templates/FULL_TIME_GATI_v9.md", "file_sha256": hashlib.sha256(cin_text.encode()).hexdigest(), "required_tokens": ["candidate_name"],
         "master_id": "x", "org_id": "gati", "letter_type": "FULL_TIME", "version_num": 9}, tpl.dictionary_names(app), tmp_c)))
    shutil.rmtree(tmp_c)
    check("the system can fill exactly the approved placeholders (and template_ref)", rules.SUPPLIED_TOKENS == APPROVED | {"template_ref"})

    print("\n3. Draft pipeline, all six combinations")
    drafts, allmd = {}, {}
    for org in ("gati", "tcf"):
        for lt in ("FULL_TIME", "FIXED_TERM_FT", "INTERNSHIP"):
            cid = make_case(app, crypto, org, lt)
            res = letters.generate_draft(app, crypto, cid, actor=ACTOR, today=TODAY)
            drafts[(org, lt)] = (cid, res)
            v = letters.read_version(app, crypto, cid, res.version, actor=ACTOR, purpose="selftest")
            allmd[(org, lt)] = v["markdown"]
            check(f"{org} x {lt}: draft v1 MACHINE, case DRAFT_READY, PDF fingerprint matches",
                  res.version == 1 and status_of(app, cid) == "DRAFT_READY" and letters.sha256_hex(v["pdf"]) == res.pdf_sha256)
            md = v["markdown"]
            check(f"{org} x {lt}: name, email, contact and designation are in the letter; no token left",
                  "Asha Verma" in md and "selftest@gmail.com" in md and "9876543210" in md and "Programme Associate" in md and "{{" not in md and "{%" not in md)
    reg = {"gati": "GATI-DEL-2026-NPL-000001", "tcf": "TCF-DEL-2026-NPL-000002"}
    check("every letter shows its own organisation's registration number", all(f"Registration No. {reg[o]}" in allmd[(o, lt)] for (o, lt) in allmd))
    check("no letter shows the other organisation's registration number", all(reg["tcf" if o == "gati" else "gati"] not in allmd[(o, lt)] for (o, lt) in allmd))
    check("date of issuance is the issue date, in the letter", all("25 November 2026" not in m and "23 November 2026" in m for m in allmd.values()))
    check("compensation text is exactly the engine's (full-time and fixed-term: INR ... p.a. ... [CTF/CTO])",
          "INR 18,00,000 p.a. (Rupees Eighteen Lakh only) [CTF]" in allmd[("gati", "FULL_TIME")].replace("\\", "") and "INR 18,00,000 p.a. (Rupees Eighteen Lakh only) [CTO]" in allmd[("tcf", "FIXED_TERM_FT")].replace("\\", ""))
    check("internship compensation reads 'INR 18,000 per month (gross)'", all("INR 18,000 per month (gross)" in allmd[(o, "INTERNSHIP")] for o in ("gati", "tcf")))
    check("durations: full-time 'Permanent, open-ended appointment'; fixed-term '6 months'; internship '4 months'",
          "Permanent, open-ended appointment" in allmd[("tcf", "FULL_TIME")] and "**6 months**" in allmd[("tcf", "FIXED_TERM_FT")] and "**4 months**" in allmd[("gati", "INTERNSHIP")])
    check("policy default notice periods appear (GATI FT 60, TCF FT 90, GATI fixed 30, TCF fixed 45, internship 7)",
          "**60 calendar days**" in allmd[("gati", "FULL_TIME")] and "**90 calendar days**" in allmd[("tcf", "FULL_TIME")]
          and "**30 calendar days**" in allmd[("gati", "FIXED_TERM_FT")] and "**45 calendar days**" in allmd[("tcf", "FIXED_TERM_FT")]
          and "**7 calendar days**" in allmd[("tcf", "INTERNSHIP")])
    check("the address is no longer printed in any letter", all("Sector 5" not in m and "Noida" not in m for m in allmd.values()))
    check("no DEMO text anywhere in the six letters", not any("DEMO" in m for m in allmd.values()))
    cid, res = drafts[("gati", "FULL_TIME")]
    check("GATI letters carry the umbrella-entity warning for the reviewer", any(f.code == "UMBRELLA_ENTITY_PRINTED" for f in res.findings))
    check("TCF letters carry no such warning", not any(f.code == "UMBRELLA_ENTITY_PRINTED" for f in drafts[("tcf", "FULL_TIME")][1].findings))
    check("default notice periods raise no notice warning", not any(f.code == "NOTICE_DIFFERS_FROM_POLICY" for f in res.findings))
    pdf = letters.read_version(app, crypto, cid, 1, actor=ACTOR, purpose="selftest")["pdf"]
    text, pages = letters.pdf_text(pdf)
    check("PDF text shows the name, contact and the INR amount", "Asha Verma" in text and "9876543210" in text and "18,00,000" in text)
    check("PDF has page numbers and NO demo banner", "Page 1 of" in text and "NOT FOR ISSUANCE" not in text and "DEMO" not in text)
    cN = make_case(app, crypto, "gati", "FULL_TIME", notice=45)
    rN = letters.generate_draft(app, crypto, cN, actor=ACTOR, today=TODAY)
    check("a non-default notice period is printed and flagged for the reviewer", any(f.code == "NOTICE_DIFFERS_FROM_POLICY" for f in rN.findings) and "**45 calendar days**" in letters.read_version(app, crypto, cN, 1, actor=ACTOR, purpose="selftest", want_pdf=False)["markdown"])

    print("\n4. Storage: encrypted, immutable, audited")
    with app.cursor() as cur:
        cur.execute("SELECT markdown_ct, pdf_ct FROM offer_draft_versions WHERE case_id = %s", (cid,))
        mct, pct = cur.fetchone()
    app.rollback()
    check("draft stored as Vault ciphertext (markdown and PDF), name not in the clear", mct.startswith("vault:v1:") and pct.startswith("vault:v1:") and "Asha" not in mct)
    def upd():
        with app, app.cursor() as cur:
            cur.execute("UPDATE offer_draft_versions SET md_sha256 = %s WHERE case_id = %s", ("0" * 64, cid))
    check("app role cannot rewrite a fingerprint (immutable)", raises(psycopg2.errors.InsufficientPrivilege, upd))
    app.rollback()
    def dele():
        with app, app.cursor() as cur:
            cur.execute("DELETE FROM offer_draft_versions WHERE case_id = %s", (cid,))
    check("app role cannot delete a draft", raises(psycopg2.errors.InsufficientPrivilege, dele))
    app.rollback()
    with app.cursor() as cur:
        cur.execute("SELECT action, detail FROM audit_log WHERE case_id = %s AND action IN ('draft_generated','draft_read')", (cid,))
        rows_ = cur.fetchall()
        details = " ".join(r[1] for r in rows_)
    app.rollback()
    check("draft read/generate audited, without personal data", "Asha" not in details and "9876543210" not in details and "18,00,000" not in details and {"draft_read", "draft_generated"} <= {r[0] for r in rows_})
    v2 = letters.generate_draft(app, crypto, cid, actor=ACTOR, today=TODAY)
    check("regenerating adds version 2 and keeps version 1", v2.version == 2 and [x["version"] for x in letters.list_versions(app, cid)] == [1, 2])
    if owner:
        with owner.cursor() as cur:
            cur.execute("SELECT pdf_ct FROM offer_draft_versions WHERE case_id = %s AND version = 2", (cid,))
            other = cur.fetchone()[0]
            cur.execute("UPDATE offer_draft_versions SET pdf_ct = %s WHERE case_id = %s AND version = 1", (other, cid))
        owner.commit()
        check("a swapped ciphertext is caught by the fingerprint check", raises(letters.IntegrityError, lambda: letters.read_version(app, crypto, cid, 1, actor=ACTOR, purpose="selftest")))
    else:
        skip("swapped-ciphertext test", 1)

    print("\n5. Hostile values cannot become structure or trigger fetches")
    nasty = {
        "markdown image": "![x](http://127.0.0.1:9/leak.png) Lead", "html script": "<script>alert(1)</script> Lead",
        "html img": '<img src="http://127.0.0.1:9/x"> Lead', "link": "[click](http://127.0.0.1:9/) Lead",
        "heading": "# Big heading", "rule": "---", "table pipe": "a | b | c", "list item": "- one\n- two", "numbered": "1. first",
        "backticks": "`code` and *bold* and _it_", "newlines": "Line one\n\nLine two\r\nLine three",
        "bidi override": "Lead \u202e evil \u202c", "devanagari": "\u092a\u0930\u093f\u092f\u094b\u091c\u0928\u093e \u0905\u0927\u093f\u0915\u093e\u0930\u0940"}
    base_c = make_case(app, crypto, "tcf", "FULL_TIME")
    base_r = letters.generate_draft(app, crypto, base_c, actor=ACTOR, today=TODAY)
    base_html = render.to_html(letters.read_version(app, crypto, base_c, base_r.version, actor=ACTOR, purpose="selftest")["markdown"])
    shape = lambda h: tuple(h.count(t_) for t_ in ("<hr", "<li>", "<h1", "<h2", "<h3", "<table", "<tr>", "<blockquote", "<p>"))
    for field in ("designation", "name"):
        for label, val in nasty.items():
            kw = {"designation": val} if field == "designation" else {"name": val}
            c = make_case(app, crypto, "tcf", "FULL_TIME", **kw)
            try:
                r = letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)
                v = letters.read_version(app, crypto, c, r.version, actor=ACTOR, purpose="selftest")
                html = render.to_html(v["markdown"])
                ok = (not any(x in html for x in ("<script", "<img", "<a ", "<iframe")) and not letters.validate_html(html)
                      and len(v["pdf"]) > 2000 and shape(html) == shape(base_html))
                check(f"hostile {field} ({label}) stays inert text: same page structure, no tags, draft builds", ok)
            except Exception as exc:
                check(f"hostile {field} ({label}) stays inert text: same page structure, no tags, draft builds", False, f"{type(exc).__name__}: {exc}")
    for label, val in (("jinja expression", "{{ 7*7 }}"), ("jinja tag", "{% for x in y %}"), ("config probe", "{{ config }}")):
        for field in ("designation", "name"):
            kw = {"designation": val} if field == "designation" else {"name": val}
            c = make_case(app, crypto, "tcf", "FULL_TIME", **kw)
            check(f"{field} with template syntax ({label}) is refused, case stays DETAILS_SUBMITTED",
                  raises(letters.LetterError, lambda c=c: letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)) and status_of(app, c) == "DETAILS_SUBMITTED")
    c = make_case(app, crypto, "tcf", "FULL_TIME", designation="x" * 150, name="y" * 120)
    check("very long designation (150) and name (120) build a valid draft", letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY).version == 1)
    check("fill() is strict: a missing value is an error, never blank", raises(Exception, lambda: render.fill("Hi {{ candidate_name }} {{ nope }}", {"candidate_name": "A"})))
    check("PDF engine refuses to fetch anything", raises(ValueError, lambda: render._deny("http://example.invalid/x")))

    print("\n6. Validators catch tampering (Gate B)")
    cid, res = drafts[("tcf", "FIXED_TERM_FT")]
    master = tpl.resolve_live_master(app, "tcf", "FIXED_TERM_FT")
    asm = letters.assemble(app, crypto, cid, actor=ACTOR, today=TODAY)
    good = render.fill(master.source, asm.values)
    codes = lambda md: {f.code for f in letters.validate_markdown(md, asm, master.scalar_tokens) if f.level == "error"}
    check("untouched draft: no errors", codes(good) == set())
    check("leftover token detected", "TOKEN_LEFT" in codes(good + "\n{{ x }}"))
    check("wrong registration number detected", "REG_NO_MISMATCH" in codes(good.replace("TCF-DEL-2026-NPL-000002", "TCF-DEL-2026-NPL-000009")))
    check("registration number removed detected", "ORG_ID_MISSING" in codes(good.replace("TCF-DEL-2026-NPL-000002", "")))
    check("another organisation's registration number detected", "OTHER_ORG_CIN" in codes(good + "\nGATI-DEL-2026-NPL-000001"))
    check("another organisation named in the letter detected", "OTHER_ORG_NAMED" in codes(good + "\nGATI Foundation"))
    check("letterhead address changed detected", "LETTERHEAD_ADDRESS_MISMATCH" in codes(good.replace("PLACEHOLDER ADDRESS", "12 Elsewhere Road")))
    check("candidate name changed detected", "VALUE_DIFFERS" in codes(good.replace("Asha Verma", "Someone Else")))
    check("compensation edited by hand detected", "VALUE_DIFFERS" in codes(good.replace("INR 18,00,000", "INR 28,00,000")))
    check("notice period edited by hand detected", "VALUE_DIFFERS" in codes(good.replace("45 calendar days", "5 calendar days")))
    check("email changed detected", "VALUE_DIFFERS" in codes(good.replace("selftest@gmail.com", "other@gmail.com")))
    check("HTML with <img src> is rejected by Gate C1", any(f.code == "HTML_ATTR" for f in letters.validate_html('<p><img src="http://x/y"></p>')))
    check("HTML with <script> is rejected by Gate C1", any(f.code == "HTML_TAG" for f in letters.validate_html("<script>1</script>")))
    check("a PDF that is not a PDF is rejected", letters.validate_pdf(b"hello", asm)[0].code == "PDF_SHAPE")

    print("\n7. P1 hard stop, integrity, minor gate, erasure")
    c = make_case(app, crypto, "gati", "INTERNSHIP")
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree("templates", tmp / "templates")
    p = tmp / tpl.find_live_master_row(app, "gati", "INTERNSHIP")["storage_path"]
    p.write_bytes(p.read_bytes() + b"\nTampered.\n")
    check("tampered master file refused (hash mismatch)", raises(tpl.TemplateIntegrityError, lambda: letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY, root=tmp)))
    check("tampered master blocks the case and opens a coverage request", status_of(app, c) == "BLOCKED_NO_MASTER_TEMPLATE")
    shutil.rmtree(tmp)
    r = letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)
    check("once the master is intact the blocked case drafts normally", r.version == 1 and status_of(app, c) == "DRAFT_READY")
    if owner:
        with owner.cursor() as cur:
            cur.execute("DELETE FROM template_coverage_requests WHERE triggered_by_case_id IN (SELECT case_id FROM candidate_cases WHERE created_by = %s)", (ACTOR,))
            cur.execute("UPDATE template_masters SET status = 'ARCHIVED_READONLY' WHERE org_id = 'tcf' AND letter_type = 'INTERNSHIP' AND status = 'LIVE' RETURNING master_id")
            archived_id = cur.fetchone()[0]
        owner.commit()
        try:
            c2 = make_case(app, crypto, "tcf", "INTERNSHIP")
            check("no LIVE master -> P1 refuses", raises(tpl.NoMasterError, lambda: letters.generate_draft(app, crypto, c2, actor=ACTOR, today=TODAY)))
            check("P1: case BLOCKED_NO_MASTER_TEMPLATE", status_of(app, c2) == "BLOCKED_NO_MASTER_TEMPLATE")
            c3 = make_case(app, crypto, "tcf", "INTERNSHIP")
            raises(tpl.NoMasterError, lambda: letters.generate_draft(app, crypto, c3, actor=ACTOR, today=TODAY))
            with owner.cursor() as cur:
                cur.execute("SELECT count(*) FROM template_coverage_requests WHERE org_id = 'tcf' AND letter_type = 'INTERNSHIP' AND status = 'OPEN'")
                n = cur.fetchone()[0]
            owner.rollback()
            check("two blocked cases share ONE open coverage request", n == 1)
            check("no offered letter type for the gap", "INTERNSHIP" not in [x["code"] for x in tpl.offered_letter_types(app, "tcf")])
        finally:
            with owner.cursor() as cur:
                cur.execute("UPDATE template_masters SET status = 'LIVE' WHERE master_id = %s", (archived_id,))
                cur.execute("DELETE FROM template_coverage_requests WHERE org_id = 'tcf' AND letter_type = 'INTERNSHIP'")
            owner.commit()
        check("master restored: letter types offered again", "INTERNSHIP" in [x["code"] for x in tpl.offered_letter_types(app, "tcf")])
    else:
        skip("missing-master / shared coverage request tests", 5)
    c = make_case(app, crypto, "tcf", "INTERNSHIP", finish=False)
    cases.mark_link_sent(app, c, actor=ACTOR)
    cases.flag_minor(app, c)
    check("under-18 case (PARENTAL_CONSENT_REQUIRED): draft refused", raises(letters.MinorGateError, lambda: letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)))
    c = make_case(app, crypto, "tcf", "FULL_TIME", finish=False)
    check("draft refused before the candidate submits details (status)", raises(cases.InvalidTransition, lambda: letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)))
    c = make_case(app, crypto, "tcf", "FULL_TIME", with_terms=False)
    check("legacy case without letter terms: clear error", raises(letters.LetterError, lambda: letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)))
    c = make_case(app, crypto, "gati", "FULL_TIME", comp={"annual_ctc": 5000000})
    r = letters.generate_draft(app, crypto, c, actor=ACTOR, today=TODAY)
    check("CTC outside the bands: draft built with a reviewer warning", any(f.code == "CTC_OUTSIDE_BANDS" for f in r.findings))
    check("bad inputs refused at case creation (negative CTC)", raises(ValueError, lambda: make_case(app, crypto, "gati", "FULL_TIME", comp={"annual_ctc": -1})))
    check("bad inputs refused at case creation (empty designation)", raises(ValueError, lambda: make_case(app, crypto, "gati", "FULL_TIME", designation="  ")))
    check("bad inputs refused at case creation (joining date in the past)", raises(ValueError, lambda: make_case(app, crypto, "gati", "FULL_TIME", joining="2020-01-01")))
    check("bad inputs refused at case creation (notice period 0)", raises(ValueError, lambda: make_case(app, crypto, "gati", "FULL_TIME", notice=0, terms_extra={"notice_period_days": 0})))
    check("bad inputs refused at case creation (internship without duration)", raises(ValueError, lambda: make_case(app, crypto, "gati", "INTERNSHIP", terms_extra={"duration_months": 0})))
    check("unexpected term field refused", raises(ValueError, lambda: make_case(app, crypto, "gati", "FULL_TIME", terms_extra={"evil": "x"})))
    cases.erase_case(app, crypto, c, actor=ACTOR, reason="TEST_CLEANUP")
    with app.cursor() as cur:
        cur.execute("SELECT markdown_ct, pdf_ct, erased_at FROM offer_draft_versions WHERE case_id = %s", (c,))
        row = cur.fetchone()
    app.rollback()
    check("erasing a case blanks its drafts", row[0] is None and row[1] is None and row[2] is not None)
    check("an erased case cannot be drafted or read", raises(cases.ErasedError, lambda: letters.read_version(app, crypto, c, 1, actor=ACTOR, purpose="x")))

    print("\n7b. Publishing edited templates (the template owner's approve step)")
    if owner:
        from scripts import publish_templates as pub
        real, tmpd = Path("."), Path(tempfile.mkdtemp())
        shutil.copytree("templates", tmpd / "templates")
        f_tcf = tmpd / "templates" / "FULL_TIME_TCF_v4.md"
        try:
            c_old = make_case(app, crypto, "tcf", "FULL_TIME")
            r_old = letters.generate_draft(app, crypto, c_old, actor=ACTOR, today=TODAY)
            res = pub.publish(owner, tmpd, actor=ACTOR)
            check("publishing untouched templates changes nothing (6 unchanged)", [r["state"] for r in res] == ["UNCHANGED"] * 6)
            old_text = f_tcf.read_text(encoding="utf-8")
            check("the test sentence is in the template", "Compensation reviews are conducted annually" in old_text)
            f_tcf.write_bytes(old_text.replace("Compensation reviews are conducted annually", "Compensation reviews are normally conducted annually").replace("\n", "\r\n").encode("utf-8"))
            check("an edited file no longer matches its recorded fingerprint (this is what blocked drafting before)",
                  [r["state"] for r in tpl.verify_masters(app, tmpd) if r["storage_path"].endswith("FULL_TIME_TCF_v4.md")] == ["HASH_MISMATCH"])
            check("...and drafting from it is refused by the integrity check (P1)", raises(tpl.TemplateIntegrityError, lambda: tpl.resolve_live_master(app, "tcf", "FULL_TIME", tmpd)))
            res = pub.publish(owner, tmpd, actor=ACTOR, dry_run=True)
            check("a dry run reports the change and changes nothing", [r["state"] for r in res].count("UPDATED") == 1 and b"\r\n" in f_tcf.read_bytes()
                  and [r["state"] for r in tpl.verify_masters(app, tmpd) if r["storage_path"].endswith("FULL_TIME_TCF_v4.md")] == ["HASH_MISMATCH"])
            res = pub.publish(owner, tmpd, actor=ACTOR)
            check("publishing registers exactly the edited template", [(r["org"], r["type"], r["state"]) for r in res if r["state"] != "UNCHANGED"] == [("tcf", "FULL_TIME", "UPDATED")])
            check("Windows line endings were converted to plain ones in the file", b"\r" not in f_tcf.read_bytes())
            check("every master matches its file again", all(r["state"] == "OK" for r in tpl.verify_masters(app, tmpd)))
            with app.cursor() as cur:
                cur.execute("SELECT detail, actor FROM audit_log WHERE action = 'template_republished' ORDER BY id DESC LIMIT 1")
                det, who = cur.fetchone()
            app.rollback()
            check("the change is in the audit log with old and new fingerprints, and no template text", '"old_sha256"' in det and '"new_sha256"' in det and "Compensation" not in det and who == ACTOR)
            c_new = make_case(app, crypto, "tcf", "FULL_TIME")
            r_new = letters.generate_draft(app, crypto, c_new, actor=ACTOR, today=TODAY, root=tmpd)
            new_md = letters.read_version(app, crypto, c_new, r_new.version, actor=ACTOR, purpose="selftest", want_pdf=False)["markdown"]
            check("a new draft uses the edited wording", "normally conducted annually" in new_md and "\r" not in new_md)
            with app.cursor() as cur:
                cur.execute("SELECT master_sha256 FROM offer_draft_versions WHERE case_id = %s", (c_new,))
                sha_new = cur.fetchone()[0]
                cur.execute("SELECT master_sha256 FROM offer_draft_versions WHERE case_id = %s", (c_old,))
                sha_old = cur.fetchone()[0]
            app.rollback()
            check("each draft records the fingerprint of the template text it was built from (new vs old differ)",
                  sha_new == hashlib.sha256(f_tcf.read_bytes()).hexdigest() and sha_old != sha_new)
            orig_defaults = tpl.load_master_by_id.__defaults__
            tpl.load_master_by_id.__defaults__ = (tmpd,)
            try:
                from core import review
                check("a draft made from the OLD wording cannot be edited: 'regenerate the draft first'",
                      raises(letters.LetterError, lambda: review.save_edit(app, crypto, c_old, letters.read_version(app, crypto, c_old, 1, actor=ACTOR, purpose="selftest", want_pdf=False)["markdown"] + "\nExtra.\n", actor=ACTOR)))
            finally:
                tpl.load_master_by_id.__defaults__ = orig_defaults
            for label, mutate, why in (
                    ("a placeholder the system cannot fill ({{ joining_date }})", lambda t: t + "\nJoining: {{ joining_date }}\n", "cannot fill"),
                    ("an expression ({{ 7*7 }})", lambda t: t + "\n{{ 7*7 }}\n", "plain"),
                    ("a template tag ({% include %})", lambda t: t + "\n{% include 'x' %}\n", "not allowed"),
                    ("a hard-typed CIN", lambda t: t + "\nCIN U00000DL2026NPL000002\n", "CIN")):
                (tmpd / "templates" / "INTERNSHIP_GATI_v4.md").write_text(mutate((real / "templates" / "INTERNSHIP_GATI_v4.md").read_text(encoding="utf-8")), encoding="utf-8")
                res = [r for r in pub.publish(owner, tmpd, actor=ACTOR) if r["type"] == "INTERNSHIP" and r["org"] == "gati"][0]
                check(f"publishing refuses a template with {label}", res["state"] == "REFUSED" and why in res["why"], res.get("why", ""))
            (tmpd / "templates" / "INTERNSHIP_GATI_v4.md").write_bytes(b"\xff\xfe not utf-8 \x80")
            check("publishing refuses a file that is not UTF-8 text", [r for r in pub.publish(owner, tmpd, actor=ACTOR) if r["type"] == "INTERNSHIP" and r["org"] == "gati"][0]["state"] == "REFUSED")
            (tmpd / "templates" / "INTERNSHIP_GATI_v4.md").unlink()
            check("publishing refuses a missing file", [r for r in pub.publish(owner, tmpd, actor=ACTOR) if r["type"] == "INTERNSHIP" and r["org"] == "gati"][0]["state"] == "REFUSED")
            with owner.cursor() as cur:
                cur.execute("SELECT file_sha256 FROM template_masters WHERE org_id = 'gati' AND letter_type = 'INTERNSHIP'")
                refused_sha = cur.fetchone()[0]
            owner.rollback()
            check("a refused publish leaves the registered fingerprint untouched", refused_sha == hashlib.sha256(Path("templates/INTERNSHIP_GATI_v4.md").read_bytes()).hexdigest())
        finally:
            pub.publish(owner, real, actor=ACTOR)                      # put the database back to the real files
            shutil.rmtree(tmpd, ignore_errors=True)
        check("database restored: every master matches the real template files again", all(r["state"] == "OK" for r in tpl.verify_masters(app)))
    else:
        skip("publishing edited templates", 20)

    print("\n8. Cleanup")
    if owner:
        with owner.cursor() as cur:
            cur.execute("DELETE FROM template_coverage_requests WHERE triggered_by_case_id = ANY(%s)", (made,))
            cur.execute("DELETE FROM candidate_cases WHERE case_id = ANY(%s)", (made,))
        owner.commit()
        for cid_ in made:
            for k in (f"case-{cid_}-pii", f"case-{cid_}-ref"):
                try:
                    crypto.destroy_key(k)
                except Exception:
                    pass
        with owner.cursor() as cur:
            cur.execute("SELECT count(*) FROM candidate_cases WHERE case_id = ANY(%s)", (made,))
            left = cur.fetchone()[0]
        owner.rollback()
        check("test cases deleted", left == 0, f"{left} left")
    else:
        for cid_ in made:
            if status_of(app, cid_) != "ERASED":
                cases.erase_case(app, crypto, cid_, actor=ACTOR, reason="TEST_CLEANUP")
        with app.cursor() as cur:
            cur.execute("SELECT count(*) FROM candidate_cases WHERE case_id = ANY(%s) AND status <> 'ERASED'", (made,))
            left = cur.fetchone()[0]
        app.rollback()
        check("test cases crypto-erased (rows remain as ERASED metadata; delete them with the owner command in the notes)", left == 0, f"{left} not erased")
    ok, total, _ = audit.verify_chain(app)
    check("audit chain still verifies", ok)
    failed = sum(1 for ok_, _ in results if not ok_)
    print(f"\n{len(results) - failed} passed, {failed} failed" + (f", {sum(int(x.split('(')[1].split()[0]) for x in skipped)} skipped (owner-only)" if skipped else ""))
    for x in skipped:
        print(f"  not run: {x}")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
