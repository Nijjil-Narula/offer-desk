"""Outgoing email. Emails carry a link or a one-time code, never personal data or salary.

MAIL_MODE=smtp     send for real (Gmail with an app password by default; STARTTLS and certificate
                   checking are always on)
MAIL_MODE=console  print the email to the log instead. Development only: the log then contains the
                   one-time codes and links."""
from __future__ import annotations

import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr

from .config import Settings


class MailError(Exception):
    """The email could not be sent."""


def build_message(*, from_name: str, from_addr: str, to: str, subject: str, body: str) -> EmailMessage:
    msg = EmailMessage()          # raises ValueError if any header contains a newline (header injection)
    msg["Subject"] = subject
    msg["From"] = formataddr((from_name, from_addr))
    msg["To"] = to
    msg.set_content(body)
    return msg


def send_email(s: Settings, *, to: str, subject: str, body: str, from_name: str) -> None:
    if s.mail_mode == "console":
        print(f"\n[MAIL:console] to={to}\n[MAIL:console] subject={subject}\n{body}\n[MAIL:console] --- end ---\n", flush=True)
        return
    if not s.smtp_user or not s.smtp_password:
        raise MailError("SMTP_USER and SMTP_APP_PASSWORD are not set")
    try:
        msg = build_message(from_name=from_name, from_addr=s.smtp_user, to=to, subject=subject, body=body)
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
    except smtplib.SMTPResponseException as exc:
        # The server answered with an error (login refused, sender refused, ...). Its reply is what
        # you need to fix it. Email addresses are scrubbed from it: some servers echo the recipient.
        text = exc.smtp_error.decode("utf-8", "replace") if isinstance(exc.smtp_error, bytes) else str(exc.smtp_error)
        text = re.sub(r"[\w.+'-]+@[\w.-]+", "<address>", " ".join(text.split()))[:200]
        raise MailError(f"the mail server replied {exc.smtp_code}: {text}") from exc
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        # deliberately does not include the credentials, the recipient or the message
        raise MailError(f"email could not be sent ({type(exc).__name__})") from exc


def intake_link_email(org_name: str, url: str, ttl_hours: int) -> tuple[str, str]:
    subject = f"Your secure link from {org_name}"
    body = (
        f"{org_name} has started your offer process.\n\n"
        f"Use this secure link to continue:\n{url}\n\n"
        f"The link can be used once and expires in {ttl_hours} hours. "
        "You will be asked for a one-time code that we email to you separately.\n\n"
        "If you were not expecting this, you can ignore this email.\n"
    )
    return subject, body


def otp_email(org_name: str, code: str, minutes: int) -> tuple[str, str]:
    subject = "Your verification code"   # code stays out of the subject: subjects show on lock screens
    body = (
        f"Your verification code for {org_name} is:\n\n    {code}\n\n"
        f"It expires in {minutes} minutes and works once. "
        "Do not share it with anyone. We will never ask you for it by phone or email.\n"
    )
    return subject, body
