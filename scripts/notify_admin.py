"""Email the administrator about an automatic deployment. Used by deploy/auto-deploy.sh; never fails its caller.

    .venv/bin/python -m scripts.notify_admin "subject" "body"

Needs DEPLOY_ALERT_EMAIL in .env (set it with scripts.set_env) and the usual mail settings. Without DEPLOY_ALERT_EMAIL it only
prints. Messages carry commit ids and next steps, never secrets."""
from __future__ import annotations

import socket
import sys

from core.config import load_settings
from core.mailer import MailError, send_email
from core.staff import RoleConfigError, _parse
from scripts.vault_bootstrap import ROOT, read_env


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    subject, body = argv
    env = read_env(ROOT / ".env")
    raw = env.get("DEPLOY_ALERT_EMAIL", "").strip()
    if not raw:
        print("(DEPLOY_ALERT_EMAIL is not set in .env: this alert is logged only)")
        return 0
    try:
        found = _parse(raw, "DEPLOY_ALERT_EMAIL")
    except RoleConfigError:
        print("DEPLOY_ALERT_EMAIL is not a valid email address")
        return 1
    try:
        s = load_settings()
        for to in sorted(found):
            send_email(s, to=to, subject=f"[Offer Desk server] {subject}", body=f"{body}\n\n-- sent by {socket.gethostname()}", from_name="Offer Desk server")
    except (MailError, OSError, ValueError) as exc:
        print(f"could not send the alert email: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
