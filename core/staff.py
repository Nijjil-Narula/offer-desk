"""Who is staff, and in which role. Identity comes ONLY from headers set by nginx (device certificate) and
oauth2-proxy (Google login). The app is reachable only through them (see docker-compose networks).

Separation of duties is a configuration invariant: one Google account can hold ONE role. An account listed as both TA and
APPROVER makes the app refuse to start, so nobody can approve what they drafted."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

_EMAIL = re.compile(r"^[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,190}\.[a-z]{2,24}$")
_FP = re.compile(r"^[A-Fa-f0-9:]{0,200}$")
TA_REVOKED_STATUSES = frozenset({"ACCEPTED", "ERASED"})     # DPDP S.7(i): after acceptance the TA loses access


class RoleConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Roles:
    ta: frozenset
    approver: frozenset


@dataclass(frozen=True)
class Identity:
    email: str
    role: str                    # 'TA' | 'APPROVER'
    device_fp: str


def _parse(value: str, label: str) -> frozenset:
    out = set()
    for part in re.split(r"[,;\s]+", (value or "").strip()):
        if not part:
            continue
        part = part.lower()
        if not _EMAIL.match(part):
            raise RoleConfigError(f"{label}: {part[:3]}... is not a valid email address")
        out.add(part)
    return frozenset(out)


def roles_from_settings(settings) -> Roles:
    if getattr(settings, "removed_mtls_override", ""):
        raise RoleConfigError("DEMO_RELAX_MTLS has been REMOVED: the device certificate is always required. "
                              "Delete DEMO_RELAX_MTLS and DEMO_RELAX_MTLS_UNTIL from .env, then restart.")
    ta = _parse(settings.staff_ta_emails, "STAFF_TA_EMAILS")
    ap = _parse(settings.staff_approver_emails, "STAFF_APPROVER_EMAILS")
    if not ta or not ap:
        raise RoleConfigError("set STAFF_TA_EMAILS and STAFF_APPROVER_EMAILS in .env (at least one account each)")
    if ta & ap:
        raise RoleConfigError("the same account cannot be both TA and APPROVER (separation of duties)")
    return Roles(ta, ap)


def identity_from_headers(headers, roles: Roles) -> Optional[Identity]:
    """None unless: nginx VERIFIED a device certificate signed by our CA (X-Device-Verified is exactly "true": nginx sets it
    itself and overwrites anything a visitor sends) AND oauth2-proxy supplied exactly one valid email AND that email holds a
    role. There is no switch that turns the device check off."""
    if headers.get("X-Device-Verified") != "true":
        return None
    email = (headers.get("X-Forwarded-Email") or "").strip().lower()
    if not _EMAIL.match(email):
        return None
    fp = (headers.get("X-Client-Cert-Fingerprint") or "").strip()
    if not _FP.match(fp):
        fp = ""
    if email in roles.ta:
        return Identity(email, "TA", fp[:100])
    if email in roles.approver:
        return Identity(email, "APPROVER", fp[:100])
    return None
