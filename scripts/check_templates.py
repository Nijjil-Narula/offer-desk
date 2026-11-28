"""Report on every master template: does its file exist, and does it match the SHA-256 recorded when it was published?

    docker compose run --rm desk python -m scripts.check_templates          (inside the image: what the app really uses)
    .\\venv\\Scripts\\python.exe -m scripts.check_templates                (on your laptop: the files in your folder)

One line per master. A mismatch means the file's text changed after it was approved, or Windows line endings (CRLF) were
added. A LIVE master with a mismatch blocks drafting for that organisation and letter type (P1 integrity); an archived one
is audit history that no longer verifies. Exit code 0 = everything matches. Reads only; changes nothing."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from core import templates as tpl
from core.config import load_settings
from core.db import connect_app


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=str(tpl.TEMPLATE_ROOT), help="folder that contains templates/ (default: the project folder)")
    args = ap.parse_args()
    rows = tpl.verify_masters(connect_app(load_settings()), Path(args.root))
    print(f"{'org':5s} {'letter type':14s} {'ver':4s} {'status':18s} result")
    for r in rows:
        if r["state"] == "OK":
            result = "ok"
        elif r["state"] == "MISSING":
            result = "FILE MISSING: " + r["storage_path"]
        elif r["state"] == "BAD_PATH":
            result = "BAD PATH recorded in the database: " + r["storage_path"]
        elif r["crlf_only"]:
            result = f"DIFFERENT: Windows line endings (CRLF) were added; the words are unchanged: {r['storage_path']}"
        else:
            result = f"DIFFERENT: the file's text changed after it was published: {r['storage_path']}"
        print(f"{r['org_id']:5s} {r['letter_type']:14s} v{r['version_num']:<3d} {r['status']:18s} {result}")
    bad = [r for r in rows if r["state"] != "OK"]
    live_bad = [r for r in bad if r["status"] == "LIVE"]
    print(f"\n{len(rows) - len(bad)} of {len(rows)} masters match their recorded fingerprint"
          + ("." if not bad else f"; {len(bad)} DO NOT MATCH" + (f" (including {len(live_bad)} LIVE: drafting is blocked for them)." if live_bad else " (none of them LIVE: letters still work, but that history no longer verifies).")))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
