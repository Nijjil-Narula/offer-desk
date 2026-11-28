"""Editing and review of a draft (P2) and submission for approval.

Rules, from the blueprint:
  * the TA may edit the letter text; every change from the machine draft is a DEVIATION;
  * each deviation needs a reason code AND a written note before the letter can be submitted (P2);
  * the edited letter is re-validated and re-rendered, so what is approved is always a real, checked PDF;
  * any edit after submission or approval voids it (P3): the case goes back to DRAFT_READY."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from datetime import date, datetime
from difflib import SequenceMatcher
from typing import Optional

from psycopg2.extras import RealDictCursor

from . import audit, render, rules
from . import templates as tpl
from .cases import _advance
from .crypto import EncryptionProvider
from .letters import (Finding, LetterError, ValidationFailed, assemble, list_versions, read_version, save_version,
                      sha256_hex, validate_html, validate_markdown, validate_pdf)

REASON_CODES = ("POLICY", "LEGAL", "SENIOR_HIRE", "CORRECTION", "OTHER")
NOTE_MIN, NOTE_MAX = 10, 500
EDIT_MAX_CHARS = 100_000
EDITABLE = ("DRAFT_READY", "PENDING_APPROVAL", "APPROVED")


class UncodedDeviations(LetterError):
    def __init__(self, n: int):
        self.count = n
        super().__init__(f"{n} change(s) still need a reason code and a note")


class NothingChanged(LetterError):
    pass


@dataclass(frozen=True)
class Deviation:
    change_type: str
    clause_key: str
    before: str
    after: str

    @property
    def before_sha(self) -> str:
        return hashlib.sha256(self.before.encode("utf-8")).hexdigest()

    @property
    def after_sha(self) -> str:
        return hashlib.sha256(self.after.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------------------------------ diff
def normalise_markdown(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n") + "\n"


def check_edit_text(text: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise LetterError("the letter text is empty")
    if len(text) > EDIT_MAX_CHARS:
        raise LetterError(f"the letter text is too long ({EDIT_MAX_CHARS} characters at most)")
    for ch in text:
        cat = unicodedata.category(ch)
        if (cat == "Cc" and ch not in "\n\r\t") or cat in ("Cs", "Co", "Cn") or (cat == "Cf" and ch not in "\u200c\u200d"):
            raise LetterError("the letter text contains control or hidden formatting characters")
    return normalise_markdown(text)


def split_clauses(md: str, known_headings: Optional[set] = None) -> list[tuple[str, str]]:
    """[(clause key, text)]: a clause is a heading or a paragraph/block, keyed by the heading above it."""
    heading, n, out = "Letterhead", 0, []
    for block in re.split(r"\n[ \t]*\n", md.strip("\n")):
        block = block.strip("\n")
        if not block:
            continue
        first = block.split("\n", 1)[0]
        if re.match(r"^#{1,6} ", first):
            heading, n = re.sub(r"^#{1,6}\s*", "", first).strip()[:80], 0
            key = heading
        else:
            n += 1
            key = f"{heading} \u00b6{n}"
        if known_headings is not None and heading not in known_headings:
            key = f"(new section) \u00b6{n}" if n else "(new section)"
        out.append((key, block))
    return out


def headings_of(md: str) -> set:
    return {re.sub(r"^#{1,6}\s*", "", b.strip("\n").split("\n", 1)[0]).strip()[:80]
            for b in re.split(r"\n[ \t]*\n", md) if re.match(r"^#{1,6} ", b.strip("\n"))} | {"Letterhead"}


def diff_clauses(base_md: str, edited_md: str) -> list[Deviation]:
    a = split_clauses(normalise_markdown(base_md))
    b = split_clauses(normalise_markdown(edited_md), headings_of(base_md))
    sm = SequenceMatcher(None, [t for _, t in a], [t for _, t in b], autojunk=False)
    out: list[Deviation] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        n = min(i2 - i1, j2 - j1) if tag == "replace" else 0
        for k in range(n):
            out.append(Deviation("CHANGED", a[i1 + k][0], a[i1 + k][1], b[j1 + k][1]))
        for k in range(i1 + n, i2):
            out.append(Deviation("REMOVED", a[k][0], a[k][1], ""))
        for k in range(j1 + n, j2):
            out.append(Deviation("ADDED", b[k][0], "", b[k][1]))
    return out


def letter_date_of(markdown: str, created_at) -> date:
    """The date printed on the letter (so an edit made on a later day still validates)."""
    m = re.search(r"\*\*Date(?: of Issuance)?:\*\*\s+(\d{1,2} [A-Za-z]+ \d{4})", markdown)
    if m:
        try:
            return datetime.strptime(m.group(1), "%d %B %Y").date()
        except ValueError:
            pass
    return rules.today_ist(created_at)


# ------------------------------------------------------------------------------------------------ lookups
def _case(cur, case_id) -> dict:
    cur.execute("SELECT case_id, org_id, status, vault_pii_key, created_by FROM candidate_cases WHERE case_id = %s FOR UPDATE", (case_id,))
    row = cur.fetchone()
    if row is None:
        raise LetterError("no such case")
    return row


def latest_machine_version(conn, case_id) -> Optional[int]:
    with conn, conn.cursor() as cur:
        cur.execute("SELECT max(version) FROM offer_draft_versions WHERE case_id = %s AND kind = 'MACHINE'", (case_id,))
        return cur.fetchone()[0]


def latest_version(conn, case_id) -> Optional[dict]:
    v = list_versions(conn, case_id)
    return v[-1] if v else None


def deviation_rows(conn, case_id, version) -> list[dict]:
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT ordinal, clause_key, change_type, before_sha, after_sha, reason_code, coded_by, coded_at "
                    "FROM draft_deviations WHERE case_id = %s AND draft_version = %s ORDER BY ordinal", (case_id, version))
        return list(cur.fetchall())


def contributors(conn, case_id) -> set:
    """Everyone who created, generated, edited or submitted this case: none of them may approve it (Phase 7)."""
    with conn, conn.cursor() as cur:
        cur.execute("SELECT created_by FROM candidate_cases WHERE case_id = %s", (case_id,))
        who = {r[0] for r in cur.fetchall()}
        cur.execute("SELECT actor FROM offer_draft_versions WHERE case_id = %s", (case_id,))
        who |= {r[0] for r in cur.fetchall()}
        cur.execute("SELECT submitted_by FROM offer_submissions WHERE case_id = %s", (case_id,))
        who |= {r[0] for r in cur.fetchall()}
    return who


# ------------------------------------------------------------------------------------------------ edit
def save_edit(conn, crypto: EncryptionProvider, case_id, markdown: str, *, actor: str, ip=None) -> dict:
    """Validate, render and store an edited letter. Returns {version, deviations, findings}.
    Raises ValidationFailed (nothing saved) if the edit breaks a check, NothingChanged if it equals the machine draft."""
    text = check_edit_text(markdown)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        status = _case(cur, case_id)["status"]
    if status not in EDITABLE:
        raise LetterError(f"the letter cannot be edited while the case is {status}")
    base_v = latest_machine_version(conn, case_id)
    if base_v is None:
        raise LetterError("there is no machine draft to edit yet")
    base = read_version(conn, crypto, case_id, base_v, actor=actor, purpose="edit_base", want_pdf=False)
    devs = diff_clauses(base["markdown"], text)
    if not devs:
        raise NothingChanged("the text is identical to the machine draft")

    if not base.get("master_id"):
        raise LetterError("this draft was made from a retired template: regenerate the draft first")
    master = tpl.load_master_by_id(conn, base["master_id"])
    if base.get("master_sha256") and master.sha256 != base["master_sha256"]:
        raise LetterError("the template was changed after this draft was made: regenerate the draft first")
    stem = master.storage_path.split("/")[-1].rsplit(".", 1)[0]
    # the letter keeps the date it was generated on: validate against THAT date, not today's
    asm = assemble(conn, crypto, case_id, actor=actor, ip=ip, template_ref=stem,
                   today=letter_date_of(base["markdown"], base["created_at"]))
    findings = validate_markdown(text, asm, master.scalar_tokens, uses_table=master.uses_table)
    html = render.to_html(text)
    findings += validate_html(html)
    pdf = render.to_pdf(html)
    findings += validate_pdf(pdf, asm)
    if any(f.level == "error" for f in findings):
        audit.record(conn, actor=actor, action="edit_rejected", case_id=case_id, org_id=asm.registry["org_id"],
                     detail={"codes": sorted({f.code for f in findings if f.level == "error"})}, ip=ip)
        raise ValidationFailed(findings)

    prev = latest_version(conn, case_id)
    carried = {}
    if prev:
        with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT clause_key, change_type, before_sha, after_sha, reason_code, note_ct, coded_by, coded_at "
                        "FROM draft_deviations WHERE case_id = %s AND draft_version = %s AND reason_code IS NOT NULL",
                        (case_id, prev["version"]))
            carried = {(r["clause_key"], r["change_type"], r["before_sha"], r["after_sha"]): r for r in cur.fetchall()}

    def extra(cur, version, key, old_status):
        for i, d in enumerate(devs, start=1):
            c = carried.get((d.clause_key, d.change_type, d.before_sha, d.after_sha))
            cur.execute(
                "INSERT INTO draft_deviations (case_id, draft_version, ordinal, clause_key, change_type, before_sha, "
                "after_sha, reason_code, note_ct, coded_by, coded_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (case_id, version, i, d.clause_key, d.change_type, d.before_sha, d.after_sha,
                 c and c["reason_code"], c and c["note_ct"], c and c["coded_by"], c and c["coded_at"]))
        if old_status in ("PENDING_APPROVAL", "APPROVED"):                      # P3: any edit voids the approval
            cur.execute("UPDATE offer_submissions SET voided_at = now(), void_reason = 'EDITED', voided_by = %s "
                        "WHERE case_id = %s AND voided_at IS NULL", (actor, case_id))
            _advance(cur, case_id, "DRAFT_READY")
            audit.log(cur, actor=actor, action="approval_voided", case_id=case_id, org_id=asm.registry["org_id"],
                      detail={"reason": "EDITED", "from_status": old_status, "new_version": version}, ip=ip)

    res = save_version(conn, crypto, case_id, kind="EDITED", markdown=text, pdf=pdf, findings=findings, actor=actor,
                       base_version=base_v, master_id=base["master_id"], master_sha256=base["master_sha256"], ip=ip,
                       audit_action="draft_edited", extra=extra)
    return {"version": res.version, "deviations": len(devs), "findings": findings, "result": res}


# ------------------------------------------------------------------------------------------------ reasons
def code_deviation(conn, crypto: EncryptionProvider, case_id, version: int, ordinal: int, reason_code: str, note: str,
                   *, actor: str, ip=None) -> None:
    if reason_code not in REASON_CODES:
        raise LetterError(f"reason code must be one of {', '.join(REASON_CODES)}")
    note = (note or "").strip()
    if not NOTE_MIN <= len(note) <= NOTE_MAX:
        raise LetterError(f"the note must be {NOTE_MIN} to {NOTE_MAX} characters")
    if any(unicodedata.category(c) in ("Cc", "Cf") and c not in "\n\t" for c in note):
        raise LetterError("the note contains control characters")
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        case = _case(cur, case_id)
        cur.execute("SELECT max(version) AS v FROM offer_draft_versions WHERE case_id = %s", (case_id,))
        latest_v = cur.fetchone()["v"]
        if latest_v is None or latest_v != version:
            raise LetterError("reasons can only be added to the latest version")
        if case["status"] != "DRAFT_READY":
            raise LetterError(f"reasons cannot be changed while the case is {case['status']}")
        cur.execute("UPDATE draft_deviations SET reason_code = %s, note_ct = %s, coded_by = %s, coded_at = now() "
                    "WHERE case_id = %s AND draft_version = %s AND ordinal = %s",
                    (reason_code, crypto.encrypt_json(case["vault_pii_key"], {"note": note}), actor, case_id, version, ordinal))
        if cur.rowcount != 1:
            raise LetterError("no such change")
        audit.log(cur, actor=actor, action="deviation_coded", case_id=case_id, org_id=case["org_id"],
                  detail={"version": version, "ordinal": ordinal, "reason_code": reason_code}, ip=ip)


def review_view(conn, crypto: EncryptionProvider, case_id, *, actor: str, ip=None) -> dict:
    """Everything the review page needs: latest version, its deviations with before/after text, reasons and notes.
    Decrypts the letter text and notes (audited). Deviations are recomputed from the content, never trusted from the table."""
    latest = latest_version(conn, case_id)
    if latest is None:
        raise LetterError("no draft yet")
    out = {"version": latest["version"], "kind": latest["kind"], "validation": latest["validation"], "deviations": []}
    if latest["kind"] != "EDITED":
        out["markdown"] = read_version(conn, crypto, case_id, latest["version"], actor=actor, purpose="review", want_pdf=False)["markdown"]
        return out
    cur_v = read_version(conn, crypto, case_id, latest["version"], actor=actor, purpose="review", want_pdf=False)
    base = read_version(conn, crypto, case_id, latest["base_version"], actor=actor, purpose="review_base", want_pdf=False)
    out["markdown"] = cur_v["markdown"]
    rows = {r["ordinal"]: r for r in deviation_rows(conn, case_id, latest["version"])}
    with conn, conn.cursor() as cur:
        cur.execute("SELECT vault_pii_key FROM candidate_cases WHERE case_id = %s", (case_id,))
        key = cur.fetchone()[0]
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT ordinal, note_ct FROM draft_deviations WHERE case_id = %s AND draft_version = %s AND note_ct IS NOT NULL",
                    (case_id, latest["version"]))
        notes = {r["ordinal"]: crypto.decrypt_json(key, r["note_ct"])["note"] for r in cur.fetchall()}
    for i, d in enumerate(diff_clauses(base["markdown"], cur_v["markdown"]), start=1):
        r = rows.get(i)
        coded = bool(r and r["reason_code"] and r["before_sha"] == d.before_sha and r["after_sha"] == d.after_sha)
        out["deviations"].append({"ordinal": i, "clause_key": d.clause_key, "change_type": d.change_type,
                                  "before": d.before, "after": d.after, "coded": coded,
                                  "reason_code": r["reason_code"] if coded else None, "note": notes.get(i) if coded else None})
    return out


# ------------------------------------------------------------------------------------------------ submit
def submit_for_approval(conn, crypto: EncryptionProvider, case_id, *, actor: str, ip=None) -> dict:
    """P2 gate: every deviation of the latest version must carry a reason code and a note. Case -> PENDING_APPROVAL."""
    view = review_view(conn, crypto, case_id, actor=actor, ip=ip)          # recomputed from content
    uncoded = [d for d in view["deviations"] if not d["coded"]]
    if uncoded:
        raise UncodedDeviations(len(uncoded))
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        case = _case(cur, case_id)
        if case["status"] != "DRAFT_READY":
            raise LetterError(f"only a case in DRAFT_READY can be submitted (it is {case['status']})")
        cur.execute("SELECT version, kind, pdf_sha256, md_sha256, validation FROM offer_draft_versions "
                    "WHERE case_id = %s ORDER BY version DESC LIMIT 1", (case_id,))
        v = cur.fetchone()
        if v["version"] != view["version"]:
            raise LetterError("a newer version appeared; review it first")
        cur.execute("INSERT INTO offer_submissions (case_id, draft_version, pdf_sha256, md_sha256, submitted_by) "
                    "VALUES (%s,%s,%s,%s,%s) RETURNING submission_id",
                    (case_id, v["version"], v["pdf_sha256"], v["md_sha256"], actor))
        sid = cur.fetchone()["submission_id"]
        _advance(cur, case_id, "PENDING_APPROVAL")
        audit.log(cur, actor=actor, action="submitted_for_approval", case_id=case_id, org_id=case["org_id"],
                  detail={"version": v["version"], "pdf_sha256": v["pdf_sha256"], "deviations": len(view["deviations"])}, ip=ip)
    return {"submission_id": str(sid), "version": v["version"], "pdf_sha256": v["pdf_sha256"]}
