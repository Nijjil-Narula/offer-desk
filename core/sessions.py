"""Candidate login sessions, created after a successful one-time code.

Only a hash of the session cookie is stored. A session ends after 30 idle minutes or 2 hours in
total, and is tied to the browser's User-Agent (a light binding: IP addresses change too often on
mobile networks to bind to)."""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional
from uuid import UUID

from psycopg2.extras import RealDictCursor

from . import audit

SESSION_ABSOLUTE = timedelta(hours=2)
SESSION_IDLE = timedelta(minutes=30)


@dataclass(frozen=True)
class Session:
    session_hash: str
    case_id: UUID
    purpose: str
    csrf_token: str
    age_confirmed: bool


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _ua_hash(user_agent: str) -> str:
    return hashlib.sha256((user_agent or "").encode("utf-8")).hexdigest()


def create_session(cur, case_id, purpose: str, user_agent: str) -> tuple[str, str]:
    """Create a session using the caller's cursor. Returns (raw cookie value, csrf token)."""
    raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    cur.execute(
        "INSERT INTO portal_sessions (session_hash, case_id, purpose, csrf_token, ua_hash, expires_at) "
        "VALUES (%s, %s, %s, %s, %s, now() + %s)",
        (_hash(raw), case_id, purpose, csrf, _ua_hash(user_agent), SESSION_ABSOLUTE),
    )
    return raw, csrf


def load_session(conn, raw: Optional[str], user_agent: str) -> Optional[Session]:
    """Return the session if it is still valid (and refresh its idle timer), otherwise None."""
    if not raw or len(raw) > 200:
        return None
    sh = _hash(raw)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT *, (expires_at <= now()) AS abs_expired, (last_seen_at <= now() - %s) AS idle_expired "
            "FROM portal_sessions WHERE session_hash = %s FOR UPDATE", (SESSION_IDLE, sh))
        row = cur.fetchone()
        if row is None or row["ended_at"] is not None:
            return None
        reason = None
        if row["abs_expired"] or row["idle_expired"]:
            reason = "expired"
        elif row["ua_hash"] != _ua_hash(user_agent):
            reason = "browser_mismatch"
        if reason:
            cur.execute("UPDATE portal_sessions SET ended_at = now() WHERE session_hash = %s", (sh,))
            audit.log(cur, actor="candidate", action="session_rejected", case_id=row["case_id"],
                      detail={"reason": reason})
            return None
        cur.execute("UPDATE portal_sessions SET last_seen_at = now() WHERE session_hash = %s", (sh,))
        return Session(session_hash=sh, case_id=row["case_id"], purpose=row["purpose"],
                       csrf_token=row["csrf_token"], age_confirmed=row["age_confirmed"])


def confirm_age(conn, session_hash: str) -> None:
    with conn, conn.cursor() as cur:
        cur.execute("UPDATE portal_sessions SET age_confirmed = true WHERE session_hash = %s", (session_hash,))


def end_session(conn, session_hash: str) -> None:
    with conn, conn.cursor() as cur:
        cur.execute("UPDATE portal_sessions SET ended_at = now() WHERE session_hash = %s AND ended_at IS NULL",
                    (session_hash,))
