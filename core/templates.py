"""Template masters: coverage check (P1) and integrity.

A letter can only be built from a master that is
  1. LIVE in template_masters for exactly this organisation x letter type (P1: no master, no draft),
  2. a file whose SHA-256 equals the value recorded in the database (a tampered or re-encoded file is refused),
  3. made only of the tokens in the data dictionary, matching its recorded required_tokens, using only the
     small set of template tags we allow (anything else could run logic we did not review).

Templates are Markdown with Jinja-style {{ tokens }}. The user's pack also uses docxtpl's `{% tr for %}` row
syntax; it is rewritten to plain `{% for %}` here (never silently: the tag list below is exact)."""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from psycopg2.extras import RealDictCursor

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_ROOT = Path(os.environ.get("OFFERDESK_TEMPLATE_ROOT", PROJECT_ROOT))

_PATH_RE = re.compile(r"^templates/[A-Za-z0-9_]+_v[0-9]+\.md$")
_EXPR_RE = re.compile(r"\{\{(.*?)\}\}", re.S)
_TAG_RE = re.compile(r"\{%(.*?)%\}", re.S)
_CIN_LITERAL = re.compile(r"U\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]*$")
ROW_FIELDS = {"row.component", "row.monthly_inr", "row.annual_inr", "row.is_total"}
ALLOWED_TAGS = {"for row in comp_rows", "endfor", "if row.is_total", "else", "endif"}


class TemplateError(Exception):
    """Base class. Messages are safe to show to staff."""


class NoMasterError(TemplateError):
    """P1: no LIVE master exists for this organisation x letter type."""


class TemplateIntegrityError(TemplateError):
    """The file on disk is not the file that was approved."""


class TemplateSyntaxError(TemplateError):
    """The template uses something outside the allowed token/tag set."""


@dataclass(frozen=True)
class Master:
    master_id: str
    org_id: str
    letter_type: str
    version_num: int
    storage_path: str
    sha256: str
    required_tokens: frozenset
    source: str                      # normalised template text (plain Jinja)
    scalar_tokens: frozenset
    uses_table: bool


def normalise(text: str) -> str:
    """docxtpl's `{% tr for ... %}` / `{% tr endfor %}` -> plain Jinja."""
    return re.sub(r"\{%(-?)\s*tr\s+", r"{%\1 ", text)


def scan(text: str, dictionary: Optional[set] = None) -> tuple[frozenset, bool]:
    """Return (scalar tokens, uses comp table). Raises TemplateSyntaxError for anything not on the allow-list."""
    if "{#" in text:
        raise TemplateSyntaxError("template comments ({# #}) are not allowed")
    scalars: set[str] = set()
    uses_table = False
    for m in _EXPR_RE.finditer(text):
        expr = m.group(1).strip()
        if expr in ROW_FIELDS:
            uses_table = True
        elif _TOKEN_RE.match(expr):
            scalars.add(expr)
        else:
            raise TemplateSyntaxError("an expression other than a plain {{ token }} was found in the template")
    stripped = _EXPR_RE.sub("", text)
    if "{{" in stripped or "}}" in stripped:
        raise TemplateSyntaxError("unbalanced {{ }} in template")
    for m in _TAG_RE.finditer(text):
        tag = " ".join(m.group(1).split())
        if tag not in ALLOWED_TAGS:
            raise TemplateSyntaxError(f"template tag not allowed: {tag[:40]!r}")
        if tag == "for row in comp_rows":
            uses_table = True
    if "{%" in _TAG_RE.sub("", text) or "%}" in _TAG_RE.sub("", text):
        raise TemplateSyntaxError("unbalanced {% %} in template")
    if dictionary is not None:
        unknown = scalars - dictionary
        if unknown:
            raise TemplateSyntaxError(f"tokens not in the data dictionary: {sorted(unknown)}")
    return frozenset(scalars), uses_table


def _resolve_path(storage_path: str, root: Path) -> Path:
    if not _PATH_RE.match(storage_path or ""):
        raise TemplateIntegrityError("master storage path is not an allowed template path")
    full = (root / storage_path).resolve()
    if root.resolve() not in full.parents:
        raise TemplateIntegrityError("master path escapes the template folder")
    return full


def load_master(row: dict, dictionary: set, root: Path = TEMPLATE_ROOT) -> Master:
    """Read the file, prove it is the approved one, and check its tokens. Raises a TemplateError subclass."""
    path = _resolve_path(row["storage_path"], root)
    try:
        data = path.read_bytes()
    except OSError:
        raise TemplateIntegrityError("master file is missing on disk") from None
    if hashlib.sha256(data).hexdigest() != row["file_sha256"]:
        raise TemplateIntegrityError("master file does not match its recorded SHA-256 "
                                     "(edited, or line endings/encoding changed)")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise TemplateIntegrityError("master file is not valid UTF-8") from None
    if _CIN_LITERAL.search(text):
        raise TemplateSyntaxError("a master must not contain a hard-coded CIN: use {{ cin }} (it comes from the registry)")
    source = normalise(text)
    scalars, uses_table = scan(source, dictionary)
    required = frozenset(row["required_tokens"] or [])
    if scalars != required:
        missing, extra = sorted(required - scalars), sorted(scalars - required)
        raise TemplateSyntaxError(f"template tokens differ from the approved list (missing {missing}, extra {extra})")
    return Master(str(row["master_id"]), row["org_id"], row["letter_type"], row["version_num"], row["storage_path"],
                  row["file_sha256"], required, source, scalars, uses_table)


def dictionary_names(conn) -> set:
    with conn, conn.cursor() as cur:
        cur.execute("SELECT token_name FROM data_dictionary")
        return {r[0] for r in cur.fetchall()}


def find_live_master_row(conn, org_id: str, letter_type: str) -> Optional[dict]:
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT master_id, org_id, letter_type, version_num, storage_path, file_sha256, required_tokens "
            "FROM template_masters WHERE org_id = %s AND letter_type = %s AND status = 'LIVE'", (org_id, letter_type))
        return cur.fetchone()


def resolve_live_master(conn, org_id: str, letter_type: str, root: Path = TEMPLATE_ROOT) -> Master:
    """P1. The one LIVE master for org x type, integrity-checked. NoMasterError if there is none."""
    row = find_live_master_row(conn, org_id, letter_type)
    if row is None:
        raise NoMasterError(f"no LIVE master template for {org_id} x {letter_type}")
    return load_master(row, dictionary_names(conn), root)


def offered_letter_types(conn, org_id: str) -> list[dict]:
    """Letter types that currently have a LIVE master for this organisation (the create form offers only these)."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT lt.code, lt.label, lt.may_involve_minor FROM letter_types lt WHERE EXISTS ("
            "SELECT 1 FROM template_masters m WHERE m.org_id = %s AND m.letter_type = lt.code AND m.status = 'LIVE') "
            "ORDER BY lt.code", (org_id,))
        return list(cur.fetchall())


def load_master_by_id(conn, master_id, root: Path = TEMPLATE_ROOT) -> Master:
    """The exact master a draft was built from (it may have been archived since), integrity-checked."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT master_id, org_id, letter_type, version_num, storage_path, file_sha256, required_tokens "
                    "FROM template_masters WHERE master_id = %s", (master_id,))
        row = cur.fetchone()
    if row is None:
        raise NoMasterError("the master this draft was built from no longer exists")
    return load_master(row, dictionary_names(conn), root)


def verify_masters(conn, root: Path = TEMPLATE_ROOT) -> list[dict]:
    """Check EVERY master row (LIVE and archived) against the file it points to. state is OK, MISSING, HASH_MISMATCH or BAD_PATH.
    Archived masters are never used to build letters, but their files are the audit history, so they must still match."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, letter_type, version_num, status, storage_path, file_sha256 FROM template_masters "
                    "ORDER BY org_id, letter_type, version_num")
        rows = list(cur.fetchall())
    for r in rows:
        r["actual12"], r["crlf"], r["crlf_only"] = "", False, False
        try:
            data = _resolve_path(r["storage_path"], root).read_bytes()
        except TemplateIntegrityError:
            r["state"] = "BAD_PATH"
            continue
        except OSError:
            r["state"] = "MISSING"
            continue
        actual = hashlib.sha256(data).hexdigest()
        r["actual12"], r["crlf"] = actual[:12], b"\r\n" in data
        r["crlf_only"] = r["crlf"] and hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() == r["file_sha256"]
        r["state"] = "OK" if actual == r["file_sha256"] else "HASH_MISMATCH"
    return rows
