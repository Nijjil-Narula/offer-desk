"""Append-only, hash-chained audit log.

Each row stores sha256(previous row's hash + this row's content). Editing or deleting
any past row breaks every hash after it, which verify_chain() detects. The database also
blocks UPDATE/DELETE/TRUNCATE with triggers, and the app role has no such privileges.

Honest limit: someone with owner access to Postgres could rewrite the *whole* chain.
The standing decision (D5) is to also ship the log to a write-once store outside this
database - that is a later hardening step, not done here."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Optional

_ZERO_HASH = "0" * 64
_LOCK_KEY = 727_001          # arbitrary constant: serialises writers so the chain stays linear
_FORBIDDEN_DETAIL_KEYS = {
    "name", "email", "phone", "address", "location", "salary", "ctc", "stipend",
    "dob", "pan", "aadhaar", "referee", "candidate_name", "candidate_email",
}


def _ts_text(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical(ts_text, actor, action, case_id, org_id, detail_text, device_fp, ip) -> str:
    return json.dumps(
        {
            "ts": ts_text, "actor": actor, "action": action,
            "case_id": str(case_id) if case_id else None,
            "org_id": org_id, "detail": detail_text, "device_fp": device_fp, "ip": ip,
        },
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    )


def _row_hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


def log(cur, *, actor: str, action: str, case_id=None, org_id: Optional[str] = None,
        detail: Optional[dict] = None, device_fp: Optional[str] = None,
        ip: Optional[str] = None) -> None:
    """Write one audit row using the caller's cursor, so it commits or rolls back
    together with the action it describes. Never put personal data in `detail`."""
    detail = detail or {}
    bad = _FORBIDDEN_DETAIL_KEYS & {str(k).lower() for k in detail}
    if bad:
        raise ValueError(f"audit detail must not contain personal-data keys: {sorted(bad)}")
    detail_text = json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    cur.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_KEY,))
    cur.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1")
    row = cur.fetchone()
    prev_hash = (row[0] if not isinstance(row, dict) else row["row_hash"]) if row else _ZERO_HASH

    ts = datetime.now(timezone.utc)
    canonical = _canonical(_ts_text(ts), actor, action, case_id, org_id, detail_text, device_fp, ip)
    cur.execute(
        "INSERT INTO audit_log (ts, actor, action, case_id, org_id, detail, device_fp, ip, prev_hash, row_hash) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (ts, actor, action, case_id, org_id, detail_text, device_fp, ip, prev_hash, _row_hash(prev_hash, canonical)),
    )


def record(conn, **kwargs) -> None:
    """Write one audit row in its own transaction (for events that have no other database change)."""
    with conn, conn.cursor() as cur:
        log(cur, **kwargs)


def verify_chain(conn) -> tuple[bool, int, Optional[int]]:
    """Recompute every hash. Returns (ok, rows_checked, first_bad_row_id)."""
    prev = _ZERO_HASH
    checked = 0
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, ts, actor, action, case_id, org_id, detail, device_fp, ip, prev_hash, row_hash "
            "FROM audit_log ORDER BY id"
        )
        for (rid, ts, actor, action, case_id, org_id, detail, device_fp, ip, prev_hash, row_hash) in cur:
            expected = _row_hash(prev, _canonical(_ts_text(ts), actor, action, case_id, org_id, detail, device_fp, ip))
            if prev_hash != prev or row_hash != expected:
                return False, checked, rid
            prev = row_hash
            checked += 1
    return True, checked, None
