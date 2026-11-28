"""Single-use portal links and email OTPs.

Link token : 256 random bits. Only its SHA-256 is stored, so a leaked database cannot
             hand anyone a working link. (A fast hash is fine here: the token is random,
             not a human-chosen password, so there is nothing to brute-force.)
OTP        : only 6 digits, so a plain hash would be crackable in milliseconds. It is stored
             as HMAC-SHA256 keyed with a secret "pepper" that lives in Vault, never in Postgres.
Lock-out   : failed attempts are counted per LINK, not per OTP, so asking for a fresh code
             does not reset the counter. Three failures lock the link.

Every public function commits its own work, and failed-guess counters are committed even
when the guess is rejected."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable, Optional
from uuid import UUID

from psycopg2.extras import RealDictCursor

from . import audit
from .secret_store import SecretStore

TOKEN_TTL = timedelta(hours=72)
OTP_TTL = timedelta(minutes=10)
MAX_FAILED_ATTEMPTS = 3
# Seconds the candidate must wait before asking for another code, by how many codes were already sent:
# after the 1st code wait 1 minute, after the 2nd wait 4 minutes, after the 3rd wait 10 minutes,
# and after the 4th no more codes can be requested for this link.
RESEND_WAITS = (60, 240, 600)
MAX_OTP_SENDS = len(RESEND_WAITS) + 1
PURPOSES = ("INTAKE", "OFFER_ACCEPT")
PEPPER_SECRET = "offerdesk/otp_pepper"


class TokenError(Exception):
    """reason is one of: invalid_token, revoked, used, locked, expired, too_many_sends, wait.
    For "wait", retry_after is the number of seconds until another code may be requested."""

    def __init__(self, reason: str, retry_after: int = 0):
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


@dataclass(frozen=True)
class ResendState:
    sends: int             # codes sent so far for this link
    wait_seconds: int      # 0 = a new code can be requested now
    blocked: bool          # True = no more codes can ever be requested for this link


def _resend_wait(sends: int, seconds_since_last: Optional[float]) -> tuple[int, bool]:
    """(seconds still to wait, blocked) given how many codes were sent and how long ago the last one was."""
    if sends >= MAX_OTP_SENDS:
        return 0, True
    if sends <= 0 or seconds_since_last is None:
        return 0, False
    remaining = RESEND_WAITS[sends - 1] - seconds_since_last
    return (int(remaining) + (1 if remaining % 1 else 0), False) if remaining > 0 else (0, False)


@dataclass(frozen=True)
class TokenInfo:
    case_id: UUID
    purpose: str
    token_hash: str


@dataclass(frozen=True)
class OtpResult:
    ok: bool
    reason: str                      # ok, wrong_code, locked, otp_expired, no_active_otp, or a token problem
    case_id: Optional[UUID] = None   # only set on success - failures reveal nothing about the case
    purpose: Optional[str] = None
    attempts_left: Optional[int] = None


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def otp_mac(pepper: str, token_hash: str, code: str) -> str:
    # Bound to the token, so the same code on two links produces different values.
    return hmac.new(pepper.encode("utf-8"), f"{token_hash}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def _pepper(store: SecretStore) -> str:
    return store.get_or_create(PEPPER_SECRET, lambda: secrets.token_hex(32))


def _load(cur, token_hash: str, lock: bool):
    cur.execute(
        "SELECT *, (expires_at <= now()) AS is_expired FROM portal_tokens WHERE token_hash = %s"
        + (" FOR UPDATE" if lock else ""),
        (token_hash,),
    )
    return cur.fetchone()


def _problem(row) -> Optional[str]:
    if row is None:
        return "invalid_token"
    if row["revoked_at"]:
        return "revoked"
    if row["consumed_at"]:
        return "used"
    if row["locked_at"]:
        return "locked"
    if row["is_expired"]:
        return "expired"
    return None


def issue_token(conn, case_id: UUID, purpose: str, actor: str, *, ip: Optional[str] = None) -> str:
    """Create a link token and return the RAW value (put it in the emailed link, then discard it)."""
    if purpose not in PURPOSES:
        raise ValueError(f"purpose must be one of {PURPOSES}")
    raw = secrets.token_urlsafe(32)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT org_id, status FROM candidate_cases WHERE case_id = %s", (case_id,))
        case = cur.fetchone()
        if case is None or case["status"] == "ERASED":
            raise ValueError("case does not exist or has been erased")
        # a newly issued link replaces any earlier unused one of the same kind
        cur.execute(
            "UPDATE portal_tokens SET revoked_at = now() "
            "WHERE case_id = %s AND purpose = %s AND consumed_at IS NULL AND revoked_at IS NULL",
            (case_id, purpose),
        )
        cur.execute(
            "INSERT INTO portal_tokens (token_hash, case_id, purpose, expires_at) VALUES (%s, %s, %s, now() + %s)",
            (hash_token(raw), case_id, purpose, TOKEN_TTL),
        )
        audit.log(cur, actor=actor, action="token_issued", case_id=case_id, org_id=case["org_id"],
                  detail={"purpose": purpose, "ttl_hours": int(TOKEN_TTL.total_seconds() // 3600)}, ip=ip)
    return raw


def check_token(conn, raw: str) -> TokenInfo:
    """Is this link currently usable? Raises TokenError otherwise. Does not consume it."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        row = _load(cur, hash_token(raw), lock=False)
        problem = _problem(row)
        if problem:
            raise TokenError(problem)
        return TokenInfo(case_id=row["case_id"], purpose=row["purpose"], token_hash=row["token_hash"])


def issue_otp(conn, raw: str, store: SecretStore, *, ip: Optional[str] = None) -> str:
    """Create a 6-digit code for this link and return it (to be emailed - never stored)."""
    th = hash_token(raw)
    pepper = _pepper(store)
    code = f"{secrets.randbelow(10 ** 6):06d}"
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        row = _load(cur, th, lock=True)
        problem = _problem(row)
        if problem:
            raise TokenError(problem)
        cur.execute("SELECT EXTRACT(EPOCH FROM (now() - max(created_at))) AS since FROM otp_challenges WHERE token_hash = %s", (th,))
        since = cur.fetchone()["since"]
        wait, blocked = _resend_wait(row["otp_sends"], float(since) if since is not None else None)
        if blocked:
            raise TokenError("too_many_sends")
        if wait > 0:
            raise TokenError("wait", retry_after=wait)
        cur.execute(
            "UPDATE otp_challenges SET consumed_at = now(), outcome = 'SUPERSEDED' "
            "WHERE token_hash = %s AND consumed_at IS NULL", (th,))
        cur.execute(
            "INSERT INTO otp_challenges (token_hash, code_hmac, expires_at) VALUES (%s, %s, now() + %s)",
            (th, otp_mac(pepper, th, code), OTP_TTL))
        cur.execute("UPDATE portal_tokens SET otp_sends = otp_sends + 1 WHERE token_hash = %s", (th,))
        audit.log(cur, actor="candidate", action="otp_issued", case_id=row["case_id"],
                  detail={"sends": row["otp_sends"] + 1, "purpose": row["purpose"]}, ip=ip)
    return code


def resend_state(conn, raw: str) -> ResendState:
    """How long until this link may ask for another code (for showing the countdown)."""
    th = hash_token(raw)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT t.otp_sends, EXTRACT(EPOCH FROM (now() - (SELECT max(created_at) FROM otp_challenges c "
            "WHERE c.token_hash = t.token_hash))) AS since FROM portal_tokens t WHERE t.token_hash = %s", (th,))
        row = cur.fetchone()
    if row is None:
        return ResendState(0, 0, False)
    wait, blocked = _resend_wait(row["otp_sends"], float(row["since"]) if row["since"] is not None else None)
    return ResendState(row["otp_sends"], wait, blocked)


def release_failed_send(conn, raw: str) -> None:
    """The email carrying a freshly issued code could not be sent. Give the send back, so a delivery failure
    neither costs the candidate one of their codes nor starts a wait, and bring back the previous code if it is
    still valid (issuing a new code had replaced it)."""
    th = hash_token(raw)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        row = _load(cur, th, lock=True)
        if row is None:
            return
        cur.execute("SELECT challenge_id FROM otp_challenges WHERE token_hash = %s AND consumed_at IS NULL FOR UPDATE", (th,))
        failed = cur.fetchone()
        if failed is None:
            return
        # backdated so it no longer counts as "the last send" when working out the wait
        cur.execute("UPDATE otp_challenges SET consumed_at = now(), outcome = 'SUPERSEDED', "
                    "created_at = created_at - interval '30 days' WHERE challenge_id = %s", (failed["challenge_id"],))
        cur.execute(
            "UPDATE otp_challenges SET consumed_at = NULL, outcome = NULL WHERE challenge_id = ("
            "SELECT challenge_id FROM otp_challenges WHERE token_hash = %s AND outcome = 'SUPERSEDED' "
            "AND expires_at > now() AND challenge_id <> %s ORDER BY created_at DESC LIMIT 1)", (th, failed["challenge_id"]))
        cur.execute("UPDATE portal_tokens SET otp_sends = GREATEST(otp_sends - 1, 0) WHERE token_hash = %s", (th,))
        audit.log(cur, actor="system:portal", action="otp_send_failed", case_id=row["case_id"],
                  detail={"sends": max(row["otp_sends"] - 1, 0)})


def verify_otp(conn, raw: str, code: str, store: SecretStore, *,
               ip: Optional[str] = None, device_fp: Optional[str] = None,
               on_success: Optional[Callable] = None) -> OtpResult:
    """Check a submitted code. On success the link is consumed (single use).

    on_success(cur, case_id, purpose), if given, runs in the SAME transaction as the consumption.
    The portal uses it to create the login session, so a crash can never leave a candidate with a
    used-up link and no session."""
    th = hash_token(raw)
    pepper = _pepper(store)
    code = (code or "").strip().replace(" ", "")
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        row = _load(cur, th, lock=True)       # row lock: parallel guesses are processed one at a time
        problem = _problem(row)
        if problem:
            if row is not None:
                audit.log(cur, actor="candidate", action="otp_rejected", case_id=row["case_id"],
                          detail={"reason": problem}, ip=ip, device_fp=device_fp)
            return OtpResult(False, problem)

        cur.execute(
            "SELECT challenge_id, code_hmac, (expires_at <= now()) AS is_expired "
            "FROM otp_challenges WHERE token_hash = %s AND consumed_at IS NULL FOR UPDATE", (th,))
        challenge = cur.fetchone()
        if challenge is None:
            audit.log(cur, actor="candidate", action="otp_rejected", case_id=row["case_id"],
                      detail={"reason": "no_active_otp"}, ip=ip, device_fp=device_fp)
            return OtpResult(False, "no_active_otp")
        if challenge["is_expired"]:
            cur.execute("UPDATE otp_challenges SET consumed_at = now(), outcome = 'EXPIRED' "
                        "WHERE challenge_id = %s", (challenge["challenge_id"],))
            audit.log(cur, actor="candidate", action="otp_rejected", case_id=row["case_id"],
                      detail={"reason": "otp_expired"}, ip=ip, device_fp=device_fp)
            return OtpResult(False, "otp_expired")

        well_formed = re.fullmatch(r"\d{6}", code) is not None
        matches = hmac.compare_digest(challenge["code_hmac"], otp_mac(pepper, th, code))
        if not (well_formed and matches):
            failed = row["failed_attempts"] + 1
            locked = failed >= MAX_FAILED_ATTEMPTS
            cur.execute(
                "UPDATE portal_tokens SET failed_attempts = %s, "
                "locked_at = CASE WHEN %s THEN now() ELSE locked_at END WHERE token_hash = %s",
                (failed, locked, th))
            if locked:
                cur.execute("UPDATE otp_challenges SET consumed_at = now(), outcome = 'LOCKED' "
                            "WHERE challenge_id = %s", (challenge["challenge_id"],))
            audit.log(cur, actor="candidate", action="otp_failed", case_id=row["case_id"],
                      detail={"failed_attempts": failed, "locked": locked}, ip=ip, device_fp=device_fp)
            return OtpResult(False, "locked" if locked else "wrong_code",
                             attempts_left=max(0, MAX_FAILED_ATTEMPTS - failed))

        cur.execute("UPDATE otp_challenges SET consumed_at = now(), outcome = 'USED' "
                    "WHERE challenge_id = %s", (challenge["challenge_id"],))
        cur.execute("UPDATE portal_tokens SET consumed_at = now() WHERE token_hash = %s", (th,))
        audit.log(cur, actor="candidate", action="otp_verified", case_id=row["case_id"],
                  detail={"purpose": row["purpose"]}, ip=ip, device_fp=device_fp)
        if on_success is not None:
            on_success(cur, row["case_id"], row["purpose"])
        return OtpResult(True, "ok", case_id=row["case_id"], purpose=row["purpose"],
                         attempts_left=MAX_FAILED_ATTEMPTS - row["failed_attempts"])
