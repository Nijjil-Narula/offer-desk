"""Draft generation for one case.

    LIVE master (hash-verified, P1) -> values from the Rules Engine + registry + the case's encrypted records
    -> sandboxed fill -> Gate B (text) -> Markdown -> HTML -> Gate C1 (html) -> PDF -> Gate C2 (pdf)
    -> immutable, encrypted, SHA-256-fingerprinted version row.

Nothing here calls an AI service. Every read of personal data goes through cases.read_section (audited first)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import date
from typing import Optional

from jinja2 import UndefinedError
from psycopg2.extras import RealDictCursor

from . import audit, render, rules
from . import templates as tpl
from .cases import ErasedError, InvalidTransition, _advance, get_case_summary, read_section
from .crypto import EncryptionProvider

CIN_RE = re.compile(r"U\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}")
DRAFTABLE = ("DETAILS_SUBMITTED", "BLOCKED_NO_MASTER_TEMPLATE", "DRAFT_READY")
HTML_TAGS = {"html", "head", "meta", "title", "body", "p", "br", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "strong",
             "em", "table", "thead", "tbody", "tr", "th", "td", "blockquote", "ul", "ol", "li", "code", "pre"}
MAX_PDF_BYTES = 5 * 1024 * 1024
MAX_PAGES = 14
MAX_RESEND = 0


class LetterError(Exception):
    """Safe to show to staff: never contains personal data."""


class MinorGateError(LetterError):
    """The candidate is under 18 and verifiable parental consent has not been recorded (DPDP S.9 / Rule 10)."""


class IntegrityError(LetterError):
    """A stored draft does not match its recorded fingerprint."""


@dataclass(frozen=True)
class Finding:
    level: str            # 'error' blocks the draft; 'warning' goes to the reviewer
    code: str
    message: str

    def public(self) -> dict:
        return {"level": self.level, "code": self.code}


class ValidationFailed(LetterError):
    def __init__(self, findings: list[Finding]):
        self.findings = findings
        errors = [f for f in findings if f.level == "error"]
        super().__init__("draft failed validation: " + "; ".join(f"{f.code}" for f in errors))


@dataclass
class DraftResult:
    case_id: uuid.UUID
    version: int
    kind: str
    md_sha256: str
    pdf_sha256: str
    findings: list[Finding]
    master_id: Optional[str] = None


@dataclass
class Assembly:
    values: dict           # everything the template may use (strings, ints and comp_rows)
    meta: dict
    registry: dict
    others: list[dict]     # the other organisations (for cross-organisation leak checks)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _alnum(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.casefold())


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", text).casefold()


# ----------------------------------------------------------------------------------------- P1 and gates
def block_no_master(conn, case_id, *, actor: str, reason: str, ip=None) -> None:
    """P1 hard stop. Case -> BLOCKED_NO_MASTER_TEMPLATE; one open coverage request per org x type; audited."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, letter_type, status FROM candidate_cases WHERE case_id = %s FOR UPDATE", (case_id,))
        row = cur.fetchone()
        if row is None:
            raise LookupError("no such case")
        if row["status"] == "DETAILS_SUBMITTED":
            _advance(cur, case_id, "BLOCKED_NO_MASTER_TEMPLATE")
        cur.execute(
            "INSERT INTO template_coverage_requests (org_id, letter_type, triggered_by_case_id, requested_by_role_id) "
            "VALUES (%s,%s,%s,'ROLE_TA') ON CONFLICT (org_id, letter_type) "
            "WHERE status IN ('OPEN','IN_DRAFT') DO NOTHING", (row["org_id"], row["letter_type"], case_id))
        audit.log(cur, actor=actor, action="coverage_blocked", case_id=case_id, org_id=row["org_id"],
                  detail={"letter_type": row["letter_type"], "reason": reason}, ip=ip)


def _minor_gate(summary: dict) -> None:
    if summary["status"] == "PARENTAL_CONSENT_REQUIRED":
        raise MinorGateError("the candidate is under 18: verifiable parental consent must be recorded first")


# ----------------------------------------------------------------------------------------- assembling values
def assemble(conn, crypto: EncryptionProvider, case_id, *, actor: str, ip=None, today: Optional[date] = None,
             template_ref: Optional[str] = None) -> Assembly:
    summary = get_case_summary(conn, case_id)
    if summary is None:
        raise LetterError("no such case")
    if summary["status"] == "ERASED":
        raise ErasedError("the personal data for this case has been erased")
    _minor_gate(summary)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, legal_name, cin, registration_no, registered_address, umbrella_entity, signatory_name, "
                    "signatory_designation FROM org_registry ORDER BY org_id")
        orgs = list(cur.fetchall())
    registry = next(o for o in orgs if o["org_id"] == summary["org_id"])
    others = [o for o in orgs if o["org_id"] != summary["org_id"]]

    ta = read_section(conn, crypto, case_id, "ta_inputs", actor=actor, purpose="draft_generation", ip=ip)
    cand = read_section(conn, crypto, case_id, "candidate", actor=actor, purpose="draft_generation", ip=ip)
    if not ta or not cand:
        raise LetterError("the candidate has not submitted their details yet")
    terms = ta.get("terms")
    if not terms:
        raise LetterError("this case was created without letter terms (notice period, duration)")
    try:
        values, meta = rules.build_values(summary["org_id"], summary["letter_type"], comp_inputs=ta.get("comp_inputs") or {},
                                          terms=terms, joining_date=ta.get("joining_date"),
                                          role_title=summary["role_title"], today=today)
    except rules.RuleViolation as exc:
        raise LetterError(f"rules engine: {exc}") from None
    values.update({"candidate_name": ta["candidate_name"], "email": ta["candidate_email"], "contact": cand["phone"]})
    if template_ref:
        values["template_ref"] = template_ref
    meta["letter_type"] = summary["letter_type"]
    return Assembly(values, meta, registry, others)


# ----------------------------------------------------------------------------------------- validators
def validate_markdown(md: str, asm: Assembly, master_tokens: frozenset, *, require_values: bool = True,
                      uses_table: bool = False) -> list[Finding]:
    """Gate B: the letter text against the master, the registry and the Rules Engine."""
    out: list[Finding] = []
    err = lambda code, msg: out.append(Finding("error", code, msg))
    warn = lambda code, msg: out.append(Finding("warning", code, msg))

    if any(x in md for x in ("{{", "}}", "{%", "%}", "{#")):
        err("TOKEN_LEFT", "a template token or tag was left in the letter")
    if require_values:
        for tok in sorted(master_tokens):
            val = asm.values.get(tok)
            if val is None:
                err("VALUE_MISSING", f"no value for token {tok}")
            elif render.clean_value(tok, val) not in md:
                err("VALUE_DIFFERS", f"the value for {tok} in the letter differs from the record")

    reg = asm.registry
    ids = {x for x in (reg["cin"], reg.get("registration_no")) if x}
    if not any(i in md for i in ids):
        err("ORG_ID_MISSING", "the letter does not show the organisation's registration number")
    if set(CIN_RE.findall(md)) - {reg["cin"]}:
        err("CIN_MISMATCH", "the letter shows a CIN that is not this organisation's")
    for m in re.finditer(r"Registration No\.\s*([A-Z0-9][A-Z0-9\-]+)", md):
        if m.group(1) not in ids:
            err("REG_NO_MISMATCH", "the registration number in the letter differs from the registry")
    low = md.casefold()
    if reg["legal_name"].casefold() not in low:
        err("ORG_NAME_MISSING", "the letter does not show the organisation's legal name")
    for line in md.splitlines():
        m = re.match(r"^(?:\*\*)?Registered Office:(?:\*\*)?\s*(.+)$", line.strip())
        if m and _alnum(m.group(1)) != _alnum(reg["registered_address"]):
            err("LETTERHEAD_ADDRESS_MISMATCH", "the registered office on the letterhead differs from the registry")
    for other in asm.others:
        if other["legal_name"].casefold() in low and other["legal_name"].casefold() != reg["umbrella_entity"].casefold():
            err("OTHER_ORG_NAMED", "the letter names a different organisation of the network")
        if any(x and x in md for x in (other["cin"], other.get("registration_no"))):
            err("OTHER_ORG_CIN", "the letter shows another organisation's registration number")
    if reg["umbrella_entity"].casefold() != reg["legal_name"].casefold() and reg["umbrella_entity"].casefold() in low:
        warn("UMBRELLA_ENTITY_PRINTED", "the letter prints the umbrella/mailbox entity name; confirm this is intended "
                                        "on a candidate-facing letter")

    comp = asm.meta.get("comp")
    if comp is not None and uses_table:
        lines = md.splitlines()
        start = next((i for i, l in enumerate(lines) if l.startswith("| Compensation Component")), None)
        if start is None:
            err("COMP_TABLE_MISSING", "the compensation table is missing")
        else:
            body = []
            for l in lines[start + 2:]:
                if not l.startswith("|"):
                    break
                body.append(l)
            if len(body) != len(comp.rows):
                err("COMP_TABLE_ROWS", "the compensation table has the wrong number of rows")
            else:
                for line, row in zip(body, comp.rows):
                    cells = [c.strip().strip("*").strip() for c in line.strip().strip("|").split("|")]
                    want = [render.clean_value("c", row["component"]), row["monthly_inr"], row["annual_inr"]]
                    if cells != want:
                        err("COMP_TABLE_CELL", "a compensation table row differs from the Rules Engine output")
        raw, total = comp.raw[:-1], comp.raw[-1]
        if (sum(r["annual"] for r in raw) != total["annual"] or total["annual"] != comp.annual_ctc
                or sum(r["monthly"] for r in raw) != total["monthly"]):
            err("COMP_SUM", "the compensation columns do not add up to the total")
        for i, r in enumerate(comp.raw):
            bound = 24 if i >= len(comp.raw) - 2 else 6        # residual and total rows absorb rounding
            if abs(r["monthly"] * 12 - r["annual"]) > bound:
                err("COMP_ROUNDING", "monthly x 12 and annual differ by more than the rounding allowance")
    joining, end = asm.meta.get("joining"), asm.meta.get("end")
    if end is not None and joining is not None and end <= joining:
        err("DATES", "the end date is not after the joining date")
    for code in asm.meta.get("warnings", []):
        warn(code, {"CTC_OUTSIDE_BANDS": "the CTC is outside the policy salary bands",
                    "STIPEND_OUTSIDE_TIER": "the stipend is outside the policy tier for this duration",
                    "NOTICE_DIFFERS_FROM_POLICY": "the notice period differs from the policy default for this letter type"}.get(code, code))
    return out


def validate_html(html: str) -> list[Finding]:
    """Gate C1: the HTML may contain only plain structure: no scripts, links, images or attributes that fetch."""
    out: list[Finding] = []
    tags = {t.lower() for t in re.findall(r"<\s*/?\s*([A-Za-z][A-Za-z0-9]*)", html)}
    if tags - HTML_TAGS:
        out.append(Finding("error", "HTML_TAG", "the rendered page contains an element that is not allowed"))
    if re.search(r"<[^>]+\s(src|href|srcset|data|action|formaction|style|on[a-z]+)\s*=", html, re.I):
        out.append(Finding("error", "HTML_ATTR", "the rendered page contains an attribute that could load a resource"))
    return out


def pdf_text(pdf: bytes) -> tuple[str, int]:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "letter.pdf")
        with open(path, "wb") as fh:
            fh.write(pdf)
        try:
            r = subprocess.run(["pdftotext", "-enc", "UTF-8", "-layout", path, "-"], capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            raise LetterError("PDF text extraction is not available (pdftotext)") from None
    if r.returncode != 0:
        raise LetterError("PDF text extraction failed")
    text = r.stdout.decode("utf-8", "replace")
    return text, text.count("\f")


PDF_CHECK_TOKENS = ("candidate_name", "email", "contact", "designation", "date_of_issuance", "notice_period", "duration",
                    "compensation")


def validate_pdf(pdf: bytes, asm: Assembly) -> list[Finding]:
    """Gate C2: the real PDF is a PDF, a sensible size, and the words the reader sees are the values on record."""
    out: list[Finding] = []
    if not pdf.startswith(b"%PDF-") or len(pdf) < 2000 or len(pdf) > MAX_PDF_BYTES:
        return [Finding("error", "PDF_SHAPE", "the PDF is empty, oversized or not a PDF")]
    text, pages = pdf_text(pdf)
    if not 1 <= pages <= MAX_PAGES:
        out.append(Finding("error", "PDF_PAGES", "the PDF has an unexpected number of pages"))
    seen = _squash(text)
    for tok in PDF_CHECK_TOKENS:
        if tok in asm.values:
            plain = render.clean_text(tok, asm.values[tok])
            if all(ord(ch) < 128 or ch == "\u20b9" for ch in plain) and _squash(plain) not in seen:
                out.append(Finding("error", "PDF_VALUE_MISSING", f"the PDF text does not show {tok}"))
    if "http://" in text.lower() or "https://" in text.lower():
        out.append(Finding("warning", "PDF_URL_TEXT", "the letter text contains a web address"))
    return out


# ----------------------------------------------------------------------------------------- storage
def _case_key(cur, case_id) -> tuple[str, str]:
    cur.execute("SELECT vault_pii_key, org_id FROM candidate_cases WHERE case_id = %s", (case_id,))
    row = cur.fetchone()
    if row is None:
        raise LetterError("no such case")
    return row["vault_pii_key"], row["org_id"]


def save_version(conn, crypto: EncryptionProvider, case_id, *, kind: str, markdown: str, pdf: bytes,
                 findings: list[Finding], actor: str, base_version: Optional[int] = None,
                 master_id: Optional[str] = None, master_sha256: Optional[str] = None, ip=None,
                 audit_action: str = "draft_saved", advance: bool = False, extra=None) -> DraftResult:
    """Append one immutable encrypted version. Versions are numbered per case; rows are never updated."""
    md_bytes = markdown.encode("utf-8")
    md_hash, pdf_hash = sha256_hex(md_bytes), sha256_hex(pdf)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT status FROM candidate_cases WHERE case_id = %s FOR UPDATE", (case_id,))
        status = cur.fetchone()
        if status is None:
            raise LetterError("no such case")
        key, org_id = _case_key(cur, case_id)
        cur.execute("SELECT COALESCE(MAX(version), 0) + 1 AS v FROM offer_draft_versions WHERE case_id = %s", (case_id,))
        version = cur.fetchone()["v"]
        cur.execute(
            "INSERT INTO offer_draft_versions (case_id, version, kind, base_version, markdown_ct, pdf_ct, md_sha256, "
            "pdf_sha256, master_id, master_sha256, validation, actor) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (case_id, version, kind, base_version, crypto.encrypt(key, md_bytes), crypto.encrypt(key, pdf),
             md_hash, pdf_hash, master_id, master_sha256, json.dumps([f.public() for f in findings]), actor))
        if advance and status["status"] in ("DETAILS_SUBMITTED", "BLOCKED_NO_MASTER_TEMPLATE"):
            _advance(cur, case_id, "DRAFT_READY")
        if extra is not None:                       # runs in the SAME transaction as the version row
            extra(cur, version, key, status["status"])
        audit.log(cur, actor=actor, action=audit_action, case_id=case_id, org_id=org_id,
                  detail={"version": version, "kind": kind, "md_sha256": md_hash, "pdf_sha256": pdf_hash,
                          "warnings": sum(f.level == "warning" for f in findings)}, ip=ip)
    return DraftResult(case_id, version, kind, md_hash, pdf_hash, findings, master_id)


def list_versions(conn, case_id) -> list[dict]:
    """Metadata only: no personal data, no decryption."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT version, kind, base_version, md_sha256, pdf_sha256, master_id, validation, actor, created_at, "
                    "erased_at FROM offer_draft_versions WHERE case_id = %s ORDER BY version", (case_id,))
        rows = list(cur.fetchall())
    for r in rows:
        r["validation"] = json.loads(r["validation"])
    return rows


def read_version(conn, crypto: EncryptionProvider, case_id, version: Optional[int] = None, *, actor: str,
                 purpose: str, ip=None, want_pdf: bool = True, want_markdown: bool = True,
                 kind: Optional[str] = None) -> dict:
    """Decrypt a stored version. The read is audited BEFORE decrypting, and the bytes are re-hashed against the
    recorded fingerprint so a swapped ciphertext is detected."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        if version is None:
            cur.execute("SELECT * FROM offer_draft_versions WHERE case_id = %s AND (%s::text IS NULL OR kind = %s) "
                        "ORDER BY version DESC LIMIT 1", (case_id, kind, kind))
        else:
            cur.execute("SELECT * FROM offer_draft_versions WHERE case_id = %s AND version = %s", (case_id, version))
        row = cur.fetchone()
        if row is None:
            raise LetterError("no such draft version")
        if row["erased_at"] is not None:
            raise ErasedError("this draft has been erased")
        key, org_id = _case_key(cur, case_id)
        audit.log(cur, actor=actor, action="draft_read", case_id=case_id, org_id=org_id,
                  detail={"version": row["version"], "purpose": purpose, "pdf": want_pdf, "markdown": want_markdown},
                  ip=ip)
    out = dict(row)
    out["validation"] = json.loads(row["validation"])
    if want_markdown:
        md = crypto.decrypt(key, row["markdown_ct"])
        if sha256_hex(md) != row["md_sha256"]:
            raise IntegrityError("the stored letter text does not match its fingerprint")
        out["markdown"] = md.decode("utf-8")
    if want_pdf:
        pdf = crypto.decrypt(key, row["pdf_ct"])
        if sha256_hex(pdf) != row["pdf_sha256"]:
            raise IntegrityError("the stored PDF does not match its fingerprint")
        out["pdf"] = pdf
    out.pop("markdown_ct", None)
    out.pop("pdf_ct", None)
    return out


# ----------------------------------------------------------------------------------------- the pipeline
def generate_draft(conn, crypto: EncryptionProvider, case_id, *, actor: str, ip=None,
                   today: Optional[date] = None, root=None) -> DraftResult:
    summary = get_case_summary(conn, case_id)
    if summary is None:
        raise LetterError("no such case")
    if summary["status"] == "ERASED":
        raise ErasedError("the personal data for this case has been erased")
    _minor_gate(summary)
    if summary["status"] not in DRAFTABLE:
        raise InvalidTransition(f"a draft cannot be generated while the case is {summary['status']}")

    # P1: coverage hard-stop
    try:
        master = tpl.resolve_live_master(conn, summary["org_id"], summary["letter_type"], root or tpl.TEMPLATE_ROOT)
    except tpl.NoMasterError:
        block_no_master(conn, case_id, actor=actor, reason="no_live_master", ip=ip)
        raise
    except tpl.TemplateError:
        block_no_master(conn, case_id, actor=actor, reason="template_integrity", ip=ip)
        raise

    asm = assemble(conn, crypto, case_id, actor=actor, ip=ip, today=today,
                    template_ref=os.path.splitext(os.path.basename(master.storage_path))[0])
    try:
        md = render.fill(master.source, asm.values)
    except UndefinedError:
        raise LetterError("the template uses a placeholder this system cannot fill; ask the template owner to fix it") from None
    except render.ValueRejected as exc:
        audit.record(conn, actor=actor, action="draft_rejected", case_id=case_id, org_id=summary["org_id"],
                     detail={"codes": ["VALUE_REJECTED"]}, ip=ip)
        raise LetterError(f"a value cannot be placed in the letter ({exc})") from None

    findings = validate_markdown(md, asm, master.scalar_tokens, uses_table=master.uses_table)
    html = render.to_html(md)
    findings += validate_html(html)
    pdf = render.to_pdf(html)
    findings += validate_pdf(pdf, asm)
    if any(f.level == "error" for f in findings):
        audit.record(conn, actor=actor, action="draft_rejected", case_id=case_id, org_id=summary["org_id"],
                     detail={"codes": sorted({f.code for f in findings if f.level == "error"})}, ip=ip)
        raise ValidationFailed(findings)
    return save_version(conn, crypto, case_id, kind="MACHINE", markdown=md, pdf=pdf, findings=findings, actor=actor,
                        master_id=master.master_id, master_sha256=master.sha256, ip=ip,
                        audit_action="draft_generated", advance=True)
