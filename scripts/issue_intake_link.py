"""Create a case and email the candidate their secure link.
Stand-in for the TA dashboard (Phase 6). Run from the project root, for example:

    python -m scripts.issue_intake_link --org gati --type FULL_TIME --email you+test1@gmail.com

Use an inbox you control: the one-time codes are emailed to this address.
The compensation figures are SAMPLE numbers until the Rules Engine exists (Phase 5)."""
from __future__ import annotations

import argparse
import getpass
import sys
from datetime import date, timedelta

from core import cases, tokens
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app
from core.mailer import MailError, intake_link_email, send_email

SAMPLES = {
    "FULL_TIME": ("15-25 L", 1800000, [
        ("Basic salary", 75000, 900000), ("House rent allowance", 37500, 450000),
        ("Special allowance", 30000, 360000), ("Employer provident fund", 7500, 90000)]),
    "FIXED_TERM_FT": ("10-15 L", 1200000, [
        ("Basic salary", 50000, 600000), ("House rent allowance", 25000, 300000),
        ("Special allowance", 20000, 240000), ("Employer provident fund", 5000, 60000)]),
    "INTERNSHIP": ("0-5 L", None, [("Monthly stipend", 15000, None)]),
}


def sample(letter_type: str):
    band, total, rows = SAMPLES[letter_type]
    breakup = [{"component": c, "monthly": m, "annual": a} for c, m, a in rows]
    if total:
        breakup.append({"component": "Total annual compensation", "monthly": total // 12, "annual": total, "is_total": True})
    return band, {"breakup": breakup, **({"annual_ctc": total} if total else {})}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--org", required=True, choices=["gati", "tcf"])
    ap.add_argument("--type", required=True, choices=sorted(SAMPLES), dest="letter_type")
    ap.add_argument("--email", required=True, help="candidate's email (use an inbox you control)")
    ap.add_argument("--name", default="Test Candidate")
    ap.add_argument("--role", default="Programme Associate")
    ap.add_argument("--ctc", type=int, help="annual CTC in rupees (full-time / fixed-term)")
    ap.add_argument("--stipend", type=int, help="monthly stipend in rupees (internship)")
    ap.add_argument("--duration", type=int, help="months (fixed-term / internship)")
    ap.add_argument("--joining", help="joining date YYYY-MM-DD (default: 30 days from today)")
    ap.add_argument("--designation", default="Programme Associate", help="designation printed on the letter")
    ap.add_argument("--notice-days", type=int, help="notice period in days (default: the policy value)")
    ap.add_argument("--print-only", action="store_true", help="do not send the email; just print the link")
    args = ap.parse_args()

    s = load_settings()
    conn = connect_app(s)
    crypto = VaultTransitProvider.from_settings(s)
    actor = f"cli:{getpass.getuser()}"
    band, comp = sample(args.letter_type)
    terms = None
    if args.ctc or args.stipend or args.duration:           # real inputs: validated by the Rules Engine, letter-ready
        comp = {"stipend_monthly": args.stipend or 18000} if args.letter_type == "INTERNSHIP" else {"annual_ctc": args.ctc or 1800000}
        band = None
        terms = {}
        if args.notice_days:
            terms["notice_period_days"] = args.notice_days
        if args.letter_type != "FULL_TIME":
            terms["duration_months"] = args.duration or (4 if args.letter_type == "INTERNSHIP" else 6)

    ref = cases.create_case(
        conn, crypto, org_id=args.org, letter_type=args.letter_type, role_title=(args.designation if terms is not None else args.role), created_by=actor,
        candidate_name=args.name, candidate_email=args.email, comp_inputs=comp, salary_band_label=band,
        joining_date=args.joining or (date.today() + timedelta(days=30)).isoformat(), terms=terms)
    raw = tokens.issue_token(conn, ref.case_id, "INTAKE", actor)
    link = f"{s.portal_base_url}/portal/t/{raw}"
    summary = cases.get_case_summary(conn, ref.case_id)

    emailed = False
    if not args.print_only:
        subject, body = intake_link_email(summary["org_legal_name"], link, int(tokens.TOKEN_TTL.total_seconds() // 3600))
        try:
            send_email(s, to=args.email, subject=subject, body=body, from_name=summary["sender_display_name"])
            emailed = s.mail_mode == "smtp"
        except MailError as exc:
            print(f"\nThe email could not be sent ({exc}). The case was still created; use the link below.")
    cases.mark_link_sent(conn, ref.case_id, actor=actor)

    print("\n" + "=" * 70)
    print(f"Case {ref.rotating_ref}   {summary['org_legal_name']}   {summary['letter_type_label']}")
    if emailed:
        print(f"Email sent to {args.email}.")
    elif s.mail_mode == "console" and not args.print_only:
        print("Console mode: the email above was only PRINTED, not sent. Set MAIL_MODE=smtp in .env to send real email.")
    else:
        print("Email not sent (open the link yourself).")
    print("\nSecure link (works once, expires in 72 hours, treat it like a password):\n")
    print(f"  {link}\n")
    print("=" * 70)
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
