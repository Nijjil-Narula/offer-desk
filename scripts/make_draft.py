"""Generate a letter draft for a case (stand-in for the TA dashboard's button). Runs inside the desk container:

    docker compose run --rm desk python -m scripts.make_draft --ref CR-1A2B3C4D5E6F [--out letter.pdf]

The case must have status DETAILS_SUBMITTED (or DRAFT_READY / BLOCKED_NO_MASTER_TEMPLATE). --out writes the PDF,
which contains personal data: treat the file like the candidate's record."""
from __future__ import annotations

import argparse
import getpass
import sys

from core import letters
from core import templates as tpl
from core.config import load_settings
from core.crypto import VaultTransitProvider
from core.db import connect_app


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ref", required=True, help="the case reference shown by issue_intake_link (CR-...)")
    ap.add_argument("--out", help="also write the PDF to this path")
    args = ap.parse_args()
    s = load_settings()
    conn, crypto = connect_app(s), VaultTransitProvider.from_settings(s)
    with conn, conn.cursor() as cur:
        cur.execute("SELECT case_id FROM candidate_cases WHERE rotating_case_ref = %s", (args.ref,))
        row = cur.fetchone()
    if row is None:
        print("No case with that reference.")
        return 1
    actor = f"cli:{getpass.getuser()}"
    try:
        res = letters.generate_draft(conn, crypto, row[0], actor=actor)
    except tpl.NoMasterError:
        print("STOP (P1): there is no LIVE master template for this organisation and letter type. The case is now "
              "BLOCKED_NO_MASTER_TEMPLATE and a template request was opened.")
        return 2
    except letters.ValidationFailed as exc:
        print("The draft FAILED validation and was not saved:")
        for f in exc.findings:
            if f.level == "error":
                print(f"  - {f.code}: {f.message}")
        return 3
    except Exception as exc:                                    # safe messages only
        print(f"Could not build the draft: {exc}")
        return 4
    print(f"Draft v{res.version} saved (encrypted). PDF fingerprint SHA-256: {res.pdf_sha256}")
    for f in res.findings:
        print(f"  {f.level.upper()}: {f.code}: {f.message}")
    if args.out:
        pdf = letters.read_version(conn, crypto, row[0], res.version, actor=actor, purpose="cli_export", want_markdown=False)["pdf"]
        with open(args.out, "wb") as fh:
            fh.write(pdf)
        print(f"PDF written to {args.out} (contains personal data).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
