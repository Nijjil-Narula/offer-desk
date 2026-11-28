"""Send one test email using the settings in .env, to check that real email works.

    python -m scripts.send_test_email --to you@gmail.com

Run this BEFORE trying the portal: it tells you exactly what is wrong if Gmail refuses the login."""
from __future__ import annotations

import argparse
import sys

from core.config import load_settings
from core.mailer import MailError, send_email


def hint(message: str) -> str:
    if "535" in message or "Authentication" in message:
        return ("Gmail rejected the login. Check that:\n"
                "  - SMTP_USER is the SAME Gmail account that created the app password\n"
                "  - 2-Step Verification is on for that account (app passwords need it)\n"
                "  - SMTP_APP_PASSWORD is the 16-character APP password, not your normal Gmail password\n"
                "  - there are no quote marks or extra characters around the values in .env\n"
                "If unsure, create a new app password at myaccount.google.com > Security > App passwords.")
    if "SSLCertVerificationError" in message or "SSLError" in message:
        return ("The secure connection to the mail server failed its certificate check. This is often antivirus\n"
                "software or a company proxy intercepting TLS.")
    if any(x in message for x in ("gaierror", "Timeout", "Refused", "OSError", "Disconnected", "Connection")):
        return ("Could not reach the mail server. Check that your internet connection, VPN or firewall allows\n"
                "outgoing connections to the host and port above (Gmail uses smtp.gmail.com port 587).")
    return "See the message above."


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--to", required=True, help="where to send the test email (use an inbox you control)")
    args = ap.parse_args()

    s = load_settings()
    print(f"MAIL_MODE: {s.mail_mode}")
    if s.mail_mode != "smtp":
        print("MAIL_MODE is not 'smtp' in .env, so nothing would really be sent. Set MAIL_MODE=smtp and run this again.")
        return 2
    if not s.smtp_user or not s.smtp_password:
        print("SMTP_USER and/or SMTP_APP_PASSWORD are empty in .env.")
        return 2
    print(f"Sending through {s.smtp_host}:{s.smtp_port} as {s.smtp_user}")
    print(f"App password length: {len(s.smtp_password)} characters (a Gmail app password is 16)")
    try:
        send_email(s, to=args.to, subject="Offer Desk: test email",
                   body="If you can read this, real email works.\n\nThis was sent by the Offer Desk prototype.\n",
                   from_name="Offer Desk test")
    except MailError as exc:
        print(f"\nFAILED: {exc}\n\n{hint(str(exc))}")
        return 1
    print(f"\nSent. Check the inbox (and the spam folder) of {args.to}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
