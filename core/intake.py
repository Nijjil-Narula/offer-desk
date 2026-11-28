"""Issue (or re-issue) the candidate's secure link, and close a candidate question. Used by the dashboard and the CLI.
The link itself is never shown to staff: it goes only to the candidate's email."""
from __future__ import annotations

from psycopg2.extras import RealDictCursor

from . import audit, cases, tokens
from .config import Settings
from .crypto import EncryptionProvider
from .mailer import MailError, intake_link_email, send_email

LINK_STATUSES = ("CREATED", "LINK_SENT", "QUERIED", "CONSENTED")


class IntakeError(Exception):
    pass


def issue_link(conn, crypto: EncryptionProvider, settings: Settings, case_id, *, actor: str, ip=None, mail_sender=send_email) -> None:
    summary = cases.get_case_summary(conn, case_id)
    if summary is None:
        raise IntakeError("no such case")
    if summary["status"] not in LINK_STATUSES:
        raise IntakeError(f"a candidate link cannot be sent while the case is {summary['status']}")
    ta = cases.read_section(conn, crypto, case_id, "ta_inputs", actor=actor, purpose="send_link", ip=ip)
    if not ta:
        raise IntakeError("the candidate's contact details are gone (erased)")
    raw = tokens.issue_token(conn, case_id, "INTAKE", actor, ip=ip)
    link = f"{settings.portal_base_url}/portal/t/{raw}"
    subject, body = intake_link_email(summary["org_legal_name"], link, int(tokens.TOKEN_TTL.total_seconds() // 3600))
    try:
        mail_sender(settings, to=ta["candidate_email"], subject=subject, body=body, from_name=summary["sender_display_name"])
    except MailError:
        with conn, conn.cursor() as cur:                                   # an unsent link must not stay usable
            cur.execute("UPDATE portal_tokens SET revoked_at = now() WHERE token_hash = %s", (tokens.hash_token(raw),))
        raise
    if summary["status"] == "CONSENTED":
        audit.record(conn, actor=actor, action="link_reissued", case_id=case_id, org_id=summary["org_id"], ip=ip)
    else:
        cases.mark_link_sent(conn, case_id, actor=actor)


def read_queries(conn, crypto: EncryptionProvider, case_id, *, actor: str, ip=None) -> list[dict]:
    """The candidate's questions, decrypted (audited first)."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT vault_pii_key, org_id FROM candidate_cases WHERE case_id = %s", (case_id,))
        case = cur.fetchone()
        if case is None:
            raise IntakeError("no such case")
        audit.log(cur, actor=actor, action="queries_read", case_id=case_id, org_id=case["org_id"], ip=ip)
        cur.execute("SELECT query_id, message_ct, created_at, answered_at FROM case_queries WHERE case_id = %s "
                    "AND message_ct IS NOT NULL ORDER BY created_at", (case_id,))
        rows = list(cur.fetchall())
    return [{"query_id": str(r["query_id"]), "created_at": r["created_at"], "answered_at": r["answered_at"],
             "message": crypto.decrypt_json(case["vault_pii_key"], r["message_ct"])["message"]} for r in rows]


def answer_queries(conn, crypto: EncryptionProvider, settings: Settings, case_id, *, actor: str, ip=None, mail_sender=send_email) -> None:
    """The TA has answered the candidate (outside this system): close the questions and send a fresh link."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, status FROM candidate_cases WHERE case_id = %s", (case_id,))
        case = cur.fetchone()
        if case is None or case["status"] != "QUERIED":
            raise IntakeError("this case has no open question")
        cur.execute("UPDATE case_queries SET answered_at = now() WHERE case_id = %s AND answered_at IS NULL", (case_id,))
        audit.log(cur, actor=actor, action="queries_answered", case_id=case_id, org_id=case["org_id"], ip=ip)
    issue_link(conn, crypto, settings, case_id, actor=actor, ip=ip, mail_sender=mail_sender)


# ---------------------------------------------------------------------------------------------- read-only views
def list_cases(conn, status: str | None = None, limit: int = 200) -> list[dict]:
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT c.case_id, c.rotating_case_ref, c.org_id, o.legal_name, c.letter_type, lt.label AS type_label, "
            "c.role_title, c.status, c.salary_band_label, c.created_by, c.created_at, c.updated_at FROM candidate_cases c "
            "JOIN org_registry o USING (org_id) JOIN letter_types lt ON lt.code = c.letter_type "
            "WHERE (%s::text IS NULL OR c.status = %s) "
            "ORDER BY c.updated_at DESC LIMIT %s", (status, status, limit))
        return list(cur.fetchall())


def status_counts(conn) -> dict:
    """How many cases are in each status (for the filter menu)."""
    with conn, conn.cursor() as cur:
        cur.execute("SELECT status, count(*) FROM candidate_cases GROUP BY status")
        return {r[0]: r[1] for r in cur.fetchall()}


def timeline(conn, case_id, limit: int = 60) -> list[dict]:
    """Audit entries for one case (the audit log never holds personal data)."""
    import json
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT ts, actor, action, detail FROM audit_log WHERE case_id = %s ORDER BY id DESC LIMIT %s", (case_id, limit))
        rows = list(cur.fetchall())
    for r in rows:
        r["detail"] = json.loads(r["detail"])
    return rows
