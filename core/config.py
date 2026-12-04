"""Settings. Reads <project>/.env, then lets real environment variables override it."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
APP_DB_ROLE = "offerdesk_app"   # created by migration 001; password comes from .env


def _read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    # utf-8-sig: tolerate the BOM that Notepad / PowerShell can add
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()                      # also strips a stray \r from Windows line endings
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        values[key.strip()] = val
    return values


@dataclass(frozen=True)
class Settings:
    owner_db: Optional[dict]   # migrations / admin only. None inside containers: the portal never holds it
    app_db: dict               # psycopg2 connect kwargs for the running app (least privilege)
    app_db_password: str
    vault_addr: str
    vault_token: str           # the scoped app token, never the root token
    # --- email ---
    mail_mode: str             # "smtp" sends for real, "console" prints the email to the log (dev only)
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    # --- portal ---
    portal_base_url: str
    dpo_contact: str
    demo_banner: bool
    staff_ta_emails: str = ""          # comma-separated Google accounts allowed to draft (role TA)
    staff_approver_emails: str = ""    # comma-separated Google accounts allowed to approve (role APPROVER)
    staff_public_origin: str = "https://localhost:8443"   # the address staff type in the browser (used to check Origin on POSTs)
    require_device_cert: bool = False  # set REQUIRE_DEVICE_CERT=true (and enable mTLS in nginx) to require staff device certs
    require_staff_login: bool = True  # ON by default. Set REQUIRE_STAFF_LOGIN=false (and route nginx straight to app) only for an open demo


def _token_from_file(path: str) -> str:
    """Optional: the OpenBao Agent keeps the app's token in a file (VAULT_TOKEN_FILE) and renews it, so no token sits in .env."""
    try:
        tok = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"VAULT_TOKEN_FILE {path} cannot be read - is the OpenBao Agent running?") from exc
    if not tok:
        raise RuntimeError(f"VAULT_TOKEN_FILE {path} is empty - the OpenBao Agent has not logged in yet")
    return tok


def load_settings(env_file: Path | None = None) -> Settings:
    merged = _read_env_file(env_file or PROJECT_ROOT / ".env")
    merged.update({k: v for k, v in os.environ.items() if v != ""})

    def need(key: str) -> str:
        val = merged.get(key)
        if not val or val.startswith("replace-with"):
            raise RuntimeError(f"{key} is missing or still a placeholder - set it in .env")
        return val

    base = {
        "host": merged.get("DB_HOST", "127.0.0.1"),
        "port": int(merged.get("DB_PORT", "5432")),
        "dbname": need("POSTGRES_DB"),
        "options": "-c timezone=UTC",
    }
    owner_db = None
    if merged.get("POSTGRES_USER") and merged.get("POSTGRES_PASSWORD"):
        owner_db = {**base, "user": merged["POSTGRES_USER"], "password": merged["POSTGRES_PASSWORD"]}

    mail_mode = merged.get("MAIL_MODE", "console").strip().lower()
    if mail_mode not in ("smtp", "console"):
        raise RuntimeError("MAIL_MODE must be 'smtp' or 'console'")

    return Settings(
        owner_db=owner_db,
        app_db={**base, "user": APP_DB_ROLE, "password": need("APP_DB_PASSWORD")},
        app_db_password=need("APP_DB_PASSWORD"),
        vault_addr=merged.get("VAULT_ADDR", "http://127.0.0.1:8200"),
        vault_token=_token_from_file(merged["VAULT_TOKEN_FILE"]) if merged.get("VAULT_TOKEN_FILE") else need("VAULT_APP_TOKEN"),
        mail_mode=mail_mode,
        smtp_host=merged.get("SMTP_HOST", "smtp.gmail.com"),
        smtp_port=int(merged.get("SMTP_PORT", "587")),
        smtp_user=merged.get("SMTP_USER", ""),
        smtp_password=merged.get("SMTP_APP_PASSWORD", "").replace(" ", ""),   # Google shows app passwords in groups of four
        portal_base_url=merged.get("PORTAL_BASE_URL", "https://localhost:8444").rstrip("/"),
        dpo_contact=merged.get("DPO_CONTACT_EMAIL", "privacy@example.invalid"),
        demo_banner=merged.get("PORTAL_DEMO_BANNER", "1") != "0",
        staff_ta_emails=merged.get("STAFF_TA_EMAILS", ""),
        staff_approver_emails=merged.get("STAFF_APPROVER_EMAILS", ""),
        staff_public_origin=merged.get("STAFF_PUBLIC_ORIGIN", "https://localhost:8443").rstrip("/"),
        require_device_cert=merged.get("REQUIRE_DEVICE_CERT", "").strip().lower() in ("1", "true", "yes", "on"),
        require_staff_login=merged.get("REQUIRE_STAFF_LOGIN", "true").strip().lower() in ("1", "true", "yes", "on"),
    )
