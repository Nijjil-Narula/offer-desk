"""Candidate cases: creation, state changes, encrypted personal data, erasure.

Where things live:
  Postgres, plain     org, letter type, role title, salary BAND, status, timestamps
  Postgres, encrypted candidate name/email, exact compensation, address, phone, referees
  Vault               one key for the case's personal data, a SEPARATE key for referees,
                      so the 30-day referee erasure never destroys the main record

Every function commits its own work (see core/db.py)."""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import date
from typing import Optional

from psycopg2.extras import RealDictCursor

from . import audit
from .crypto import EncryptionProvider

REFEREE_RETENTION_DAYS = 30
ERASE_REASONS = {"RETENTION_EXPIRED", "DATA_SUBJECT_REQUEST", "CONSENT_WITHDRAWN", "DECLINED", "TEST_CLEANUP", "OTHER"}

# Allowed status changes. Anything else is refused, so a case cannot skip a control.
TRANSITIONS: dict[str, set[str]] = {
    "CREATED": {"LINK_SENT"},
    "LINK_SENT": {"LINK_SENT", "CONSENTED", "QUERIED", "DECLINED", "PARENTAL_CONSENT_REQUIRED"},
    "QUERIED": {"LINK_SENT", "CONSENTED", "DECLINED"},
    "PARENTAL_CONSENT_REQUIRED": {"LINK_SENT"},        # only after the parental-consent process is completed
    "CONSENTED": {"DETAILS_SUBMITTED"},
    "DETAILS_SUBMITTED": {"DRAFT_READY", "BLOCKED_NO_MASTER_TEMPLATE"},
    "BLOCKED_NO_MASTER_TEMPLATE": {"DRAFT_READY"},
    "DRAFT_READY": {"PENDING_APPROVAL"},
    "PENDING_APPROVAL": {"APPROVED", "DRAFT_READY"},   # an edit after approval sends it back
    "APPROVED": {"DISPATCHED", "DRAFT_READY"},         # an edit after approval voids it
    "DISPATCHED": {"ACCEPTED", "DECLINED"},
    "ACCEPTED": set(),
    "DECLINED": set(),
    "ERASED": set(),
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")      # no whitespace/newlines: blocks header injection
_REFEREE_PHONE_RE = re.compile(r"^[0-9+()\- ]{7,20}$")   # referees are not collected by the portal at present
_PHONE_RE = re.compile(r"[0-9]{10}")                        # candidate phone: exactly 10 digits, nothing else
_DETAIL_KEYS = {"permanent_address", "location", "phone", "email"}
_DETAIL_REQUIRED = ("permanent_address", "location", "phone", "email")
ADDRESS_MAX, LOCATION_MAX = 500, 200

# One message per field. The page script (portal/static/app.js) shows the same wording.
FIELD_MESSAGES = {
    "permanent_address": "Enter your permanent address.",
    "location": "Enter your current city or town.",
    "phone": "Enter exactly 10 digits, numbers only.",
    "email": "Enter a real email address, like name@gmail.com.",
}
_LOCAL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}")
_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_TLD_RE = re.compile(r"[a-z]{2,24}")
_RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}      # reserved for documentation (RFC 2606)
_RESERVED_TLDS = {"example", "test", "invalid", "localhost", "local"}


def looks_like_real_email(value: str) -> bool:
    """Strict format and domain sanity: a proper name@domain.tld, no reserved or test domains.
    It cannot tell whether the mailbox exists: that needs a confirmation email."""
    if not isinstance(value, str) or len(value) > 254 or value != value.strip():
        return False
    local, at, domain = value.partition("@")
    if not at or "@" in domain:
        return False
    if not _LOCAL_RE.fullmatch(local) or local[0] == "." or local[-1] == "." or ".." in local:
        return False
    labels = domain.lower().split(".")
    if len(labels) < 2 or not all(_LABEL_RE.fullmatch(label) for label in labels):
        return False
    if not _TLD_RE.fullmatch(labels[-1]) or labels[-1] in _RESERVED_TLDS or ".".join(labels[-2:]) in _RESERVED_DOMAINS:
        return False
    return True


class InvalidTransition(Exception):
    pass


class ErasedError(Exception):
    """The personal data for this case has been erased."""


class DetailsInvalid(ValueError):
    """The submitted details have problems. .errors maps each bad field to its message."""

    def __init__(self, errors: dict):
        super().__init__("; ".join(errors.values()))
        self.errors = errors


@dataclass(frozen=True)
class CaseRef:
    case_id: uuid.UUID
    rotating_ref: str


# ----------------------------------------------------------------- validation helpers
def _clean(value, field: str, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required")
    value = value.strip()
    if len(value) > max_len:
        raise ValueError(f"{field} is too long (max {max_len})")
    return value


def _clean_email(value, field: str = "email") -> str:
    value = _clean(value, field, 254).lower()
    if not _EMAIL_RE.match(value):
        raise ValueError(f"{field} is not a valid email address")
    return value


def _validate_details(details: dict) -> dict:
    unknown = set(details) - _DETAIL_KEYS
    if unknown:
        raise ValueError(f"unexpected fields: {sorted(unknown)}")
    clean, errors = {}, {}
    for name in _DETAIL_REQUIRED:
        value = details.get(name)
        clean[name] = value.strip() if isinstance(value, str) else ""
    if not clean["permanent_address"]:
        errors["permanent_address"] = FIELD_MESSAGES["permanent_address"]
    elif len(clean["permanent_address"]) > ADDRESS_MAX:
        errors["permanent_address"] = f"Address is too long ({ADDRESS_MAX} characters at most)."
    if not clean["location"]:
        errors["location"] = FIELD_MESSAGES["location"]
    elif len(clean["location"]) > LOCATION_MAX:
        errors["location"] = f"Location is too long ({LOCATION_MAX} characters at most)."
    if not _PHONE_RE.fullmatch(clean["phone"]):
        errors["phone"] = FIELD_MESSAGES["phone"]
    if not looks_like_real_email(clean["email"].lower() if clean["email"] else ""):
        errors["email"] = FIELD_MESSAGES["email"]
    else:
        clean["email"] = clean["email"].lower()
    if errors:
        raise DetailsInvalid(errors)
    return clean


def _validate_referees(referees: list) -> list:
    if len(referees) > 5:
        raise ValueError("at most 5 referees")
    out = []
    for r in referees:
        entry = {"name": _clean(r.get("name"), "referee name", 200)}
        if r.get("relationship"):
            entry["relationship"] = _clean(r["relationship"], "referee relationship", 100)
        if r.get("phone"):
            entry["phone"] = _clean(r["phone"], "referee phone", 20)
            if not _REFEREE_PHONE_RE.match(entry["phone"]):
                raise ValueError("referee phone is not valid")
        if r.get("email"):
            entry["email"] = _clean_email(r["email"], "referee email")
        if "phone" not in entry and "email" not in entry:
            raise ValueError("each referee needs a phone or an email")
        out.append(entry)
    return out


def _advance(cur, case_id, to_status: str) -> str:
    """Move a case to a new status if the transition is allowed. Returns the old status."""
    cur.execute("SELECT status FROM candidate_cases WHERE case_id = %s FOR UPDATE", (case_id,))
    row = cur.fetchone()
    if row is None:
        raise LookupError("no such case")
    current = row["status"] if isinstance(row, dict) else row[0]
    if to_status not in TRANSITIONS.get(current, set()):
        raise InvalidTransition(f"cannot move a case from {current} to {to_status}")
    cur.execute("UPDATE candidate_cases SET status = %s WHERE case_id = %s", (to_status, case_id))
    return current


# ----------------------------------------------------------------- create / read
def create_case(conn, crypto: EncryptionProvider, *, org_id: str, letter_type: str, role_title: str,
                created_by: str, candidate_name: str, candidate_email: str,
                comp_inputs: Optional[dict] = None, salary_band_label: Optional[str] = None,
                joining_date: Optional[str] = None, ip: Optional[str] = None,
                terms: Optional[dict] = None) -> CaseRef:
    candidate_name = _clean(candidate_name, "candidate_name", 200)
    candidate_email = _clean_email(candidate_email, "candidate_email")
    role_title = _clean(role_title, "role_title", 200)
    if joining_date:
        date.fromisoformat(joining_date)             # raises ValueError if not YYYY-MM-DD
    if terms is not None:                            # Phase 5+: validate the business inputs through the Rules Engine
        from . import rules
        terms, comp_inputs, derived_band = rules.validate_case_inputs(
            org_id, letter_type, comp_inputs or {}, terms, joining_date, role_title)
        salary_band_label = salary_band_label or derived_band

    with conn, conn.cursor() as cur:                 # validate before spending any Vault calls
        cur.execute("SELECT 1 FROM org_registry WHERE org_id = %s", (org_id,))
        if cur.fetchone() is None:
            raise ValueError(f"unknown organisation {org_id!r}")
        cur.execute("SELECT 1 FROM letter_types WHERE code = %s", (letter_type,))
        if cur.fetchone() is None:
            raise ValueError(f"unknown letter type {letter_type!r}")

    case_id = uuid.uuid4()
    pii_key, ref_key = f"case-{case_id}-pii", f"case-{case_id}-ref"
    rotating_ref = "CR-" + secrets.token_hex(6).upper()
    payload = {
        "candidate_name": candidate_name,
        "candidate_email": candidate_email,
        "comp_inputs": comp_inputs or {},
        "joining_date": joining_date,
    }
    if terms is not None:
        payload["terms"] = terms
    created_keys: list[str] = []
    try:
        crypto.create_key(pii_key); created_keys.append(pii_key)
        crypto.create_key(ref_key); created_keys.append(ref_key)
        ciphertext = crypto.encrypt_json(pii_key, payload)
        with conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO candidate_cases (case_id, rotating_case_ref, org_id, letter_type, role_title, "
                "salary_band_label, created_by, vault_pii_key, vault_referee_key, ta_inputs_ct) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (case_id, rotating_ref, org_id, letter_type, role_title, salary_band_label,
                 created_by, pii_key, ref_key, ciphertext))
            audit.log(cur, actor=created_by, action="case_created", case_id=case_id, org_id=org_id,
                      detail={"letter_type": letter_type}, ip=ip)
    except Exception:
        for key in created_keys:          # do not leave orphan keys behind
            try:
                crypto.destroy_key(key)
            except Exception:
                pass
        raise
    return CaseRef(case_id=case_id, rotating_ref=rotating_ref)


def get_case_summary(conn, case_id) -> Optional[dict]:
    """Non-personal facts the portal needs: status, organisation, letter type."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT c.case_id, c.status, c.role_title, c.letter_type, lt.label AS letter_type_label, "
            "lt.may_involve_minor, o.org_id, o.legal_name AS org_legal_name, o.sender_display_name "
            "FROM candidate_cases c JOIN org_registry o USING (org_id) "
            "JOIN letter_types lt ON lt.code = c.letter_type WHERE c.case_id = %s", (case_id,))
        return cur.fetchone()


def get_case(conn, case_id) -> Optional[dict]:
    """Non-personal columns only."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT case_id, rotating_case_ref, org_id, letter_type, role_title, salary_band_label, "
            "status, created_by, created_at, updated_at, pii_erased_at FROM candidate_cases WHERE case_id = %s",
            (case_id,))
        return cur.fetchone()


def read_section(conn, crypto: EncryptionProvider, case_id, section: str, *,
                 actor: str, purpose: str, ip: Optional[str] = None):
    """Decrypt one section: 'ta_inputs', 'candidate' or 'referees'.
    The read is audited BEFORE the data is decrypted, so a successful read always has a log row.
    Returns None when nothing is stored for that section."""
    if section not in ("ta_inputs", "candidate", "referees"):
        raise ValueError("section must be ta_inputs, candidate or referees")
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT c.org_id, c.pii_erased_at, c.vault_pii_key, c.vault_referee_key, "
            "c.ta_inputs_ct, c.candidate_ct, r.referees_ct "
            "FROM candidate_cases c LEFT JOIN candidate_referees r USING (case_id) WHERE c.case_id = %s",
            (case_id,))
        row = cur.fetchone()
        if row is None:
            raise LookupError("no such case")
        if row["pii_erased_at"]:
            raise ErasedError("personal data for this case has been erased")
        audit.log(cur, actor=actor, action="pii_read", case_id=case_id, org_id=row["org_id"],
                  detail={"section": section, "purpose": purpose}, ip=ip)
    ciphertext = {"ta_inputs": row["ta_inputs_ct"], "candidate": row["candidate_ct"],
                  "referees": row["referees_ct"]}[section]
    if ciphertext is None:
        return None
    key = row["vault_referee_key"] if section == "referees" else row["vault_pii_key"]
    return crypto.decrypt_json(key, ciphertext)


# ----------------------------------------------------------------- state changes
def mark_link_sent(conn, case_id, *, actor: str) -> None:
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        _advance(cur, case_id, "LINK_SENT")
        audit.log(cur, actor=actor, action="link_sent", case_id=case_id)


def record_consent(conn, case_id, *, notice_version: str, decision: str,
                   ip: Optional[str] = None, user_agent: Optional[str] = None,
                   crypto: Optional[EncryptionProvider] = None,
                   query_message: Optional[str] = None) -> None:
    """Record the candidate's decision on the notice and compensation breakup.
    A QUERIED decision must carry the candidate's question, which is stored encrypted."""
    targets = {"ACCEPTED": "CONSENTED", "QUERIED": "QUERIED", "DECLINED": "DECLINED"}
    if decision not in targets:
        raise ValueError("decision must be ACCEPTED, QUERIED or DECLINED")
    if decision == "QUERIED":
        query_message = _clean(query_message, "question", 1000)
        if crypto is None:
            raise ValueError("a QUERIED decision needs the encryption provider to store the question")
    ua_hash = hashlib.sha256(user_agent.encode("utf-8")).hexdigest() if user_agent else None
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        _advance(cur, case_id, targets[decision])
        cur.execute(
            "INSERT INTO consent_records (case_id, notice_version, decision, ip, user_agent_hash) "
            "VALUES (%s,%s,%s,%s,%s)", (case_id, notice_version, decision, ip, ua_hash))
        if decision == "QUERIED":
            cur.execute("SELECT vault_pii_key FROM candidate_cases WHERE case_id = %s", (case_id,))
            key = cur.fetchone()["vault_pii_key"]
            cur.execute("INSERT INTO case_queries (case_id, message_ct) VALUES (%s, %s)",
                        (case_id, crypto.encrypt_json(key, {"message": query_message})))
        audit.log(cur, actor="candidate", action="consent_recorded", case_id=case_id,
                  detail={"decision": decision, "notice_version": notice_version}, ip=ip)


def flag_minor(conn, case_id, *, ip: Optional[str] = None) -> None:
    """The candidate said they are under 18. Stop collecting data: verifiable parental consent
    (DPDP S.9 / Rule 10) must happen first. That verification process itself is NOT built here."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        _advance(cur, case_id, "PARENTAL_CONSENT_REQUIRED")
        audit.log(cur, actor="candidate", action="minor_declared", case_id=case_id, ip=ip)


def save_candidate_details(conn, crypto: EncryptionProvider, case_id, *, details: dict,
                           referees: Optional[list] = None, ip: Optional[str] = None) -> None:
    clean = _validate_details(details)
    clean_refs = _validate_referees(referees or [])
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, status, vault_pii_key, vault_referee_key FROM candidate_cases "
                    "WHERE case_id = %s FOR UPDATE", (case_id,))
        row = cur.fetchone()
        if row is None:
            raise LookupError("no such case")
        if row["status"] != "CONSENTED":
            raise InvalidTransition(f"details can only be saved after consent (case is {row['status']})")
        cur.execute("UPDATE candidate_cases SET candidate_ct = %s WHERE case_id = %s",
                    (crypto.encrypt_json(row["vault_pii_key"], clean), case_id))
        if clean_refs:
            cur.execute(
                "INSERT INTO candidate_referees (case_id, referees_ct, erase_at) "
                "VALUES (%s, %s, now() + make_interval(days => %s)) "
                "ON CONFLICT (case_id) DO UPDATE SET referees_ct = EXCLUDED.referees_ct, erase_at = EXCLUDED.erase_at, "
                "erased_at = NULL",
                (case_id, crypto.encrypt_json(row["vault_referee_key"], clean_refs), REFEREE_RETENTION_DAYS))
        _advance(cur, case_id, "DETAILS_SUBMITTED")
        audit.log(cur, actor="candidate", action="details_submitted", case_id=case_id, org_id=row["org_id"],
                  detail={"referee_count": len(clean_refs)}, ip=ip)


# ----------------------------------------------------------------- erasure
def erase_referees(conn, crypto: EncryptionProvider, case_id, *, actor: str, reason: str) -> None:
    """Crypto-erase ONLY the referee contacts. The rest of the record is untouched."""
    if reason not in ERASE_REASONS:
        raise ValueError(f"reason must be one of {sorted(ERASE_REASONS)}")
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, vault_referee_key FROM candidate_cases WHERE case_id = %s FOR UPDATE", (case_id,))
        row = cur.fetchone()
        if row is None:
            raise LookupError("no such case")
        # Key first: if the database write below failed, the data is still already unreadable.
        crypto.destroy_key(row["vault_referee_key"])
        cur.execute("UPDATE candidate_referees SET referees_ct = NULL, erased_at = COALESCE(erased_at, now()) "
                    "WHERE case_id = %s", (case_id,))
        audit.log(cur, actor=actor, action="referees_erased", case_id=case_id, org_id=row["org_id"],
                  detail={"reason": reason})


def erase_case(conn, crypto: EncryptionProvider, case_id, *, actor: str, reason: str) -> None:
    """Crypto-erase everything personal about a case. Non-personal metadata and the audit trail remain."""
    if reason not in ERASE_REASONS:
        raise ValueError(f"reason must be one of {sorted(ERASE_REASONS)}")
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, vault_pii_key, vault_referee_key FROM candidate_cases "
                    "WHERE case_id = %s FOR UPDATE", (case_id,))
        row = cur.fetchone()
        if row is None:
            raise LookupError("no such case")
        crypto.destroy_key(row["vault_pii_key"])
        crypto.destroy_key(row["vault_referee_key"])
        cur.execute("UPDATE candidate_cases SET ta_inputs_ct = NULL, candidate_ct = NULL, "
                    "pii_erased_at = COALESCE(pii_erased_at, now()), status = 'ERASED' WHERE case_id = %s", (case_id,))
        cur.execute("UPDATE candidate_referees SET referees_ct = NULL, erased_at = COALESCE(erased_at, now()) "
                    "WHERE case_id = %s", (case_id,))
        cur.execute("UPDATE portal_tokens SET revoked_at = now() "
                    "WHERE case_id = %s AND revoked_at IS NULL AND consumed_at IS NULL", (case_id,))
        cur.execute("UPDATE portal_sessions SET ended_at = now() WHERE case_id = %s AND ended_at IS NULL", (case_id,))
        cur.execute("UPDATE case_queries SET message_ct = NULL WHERE case_id = %s", (case_id,))
        cur.execute("UPDATE draft_deviations SET note_ct = NULL WHERE case_id = %s", (case_id,))
        cur.execute("UPDATE offer_submissions SET voided_at = COALESCE(voided_at, now()), "
                    "void_reason = COALESCE(void_reason, 'ERASED'), voided_by = COALESCE(voided_by, %s) "
                    "WHERE case_id = %s", (actor, case_id))
        cur.execute("UPDATE offer_draft_versions SET markdown_ct = NULL, pdf_ct = NULL, "
                    "erased_at = COALESCE(erased_at, now()) WHERE case_id = %s", (case_id,))
        audit.log(cur, actor=actor, action="case_erased", case_id=case_id, org_id=row["org_id"],
                  detail={"reason": reason})
