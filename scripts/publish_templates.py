"""Register edited template files as the live masters. Run on your laptop, from the project folder, after editing a template:

    .\\venv\\Scripts\\python.exe -m scripts.publish_templates              (add --dry-run to only look)
    docker compose build ; docker compose up -d                          (so the running app uses the new text)

Why this exists: each live master is locked to the SHA-256 of its file, so a letter can never be built from text nobody
approved. Edit a file without telling the system and drafting for that letter type is refused (P1 integrity). This command
is the "approve" step for the demo: the template owner confirms the file is the one to use, the new fingerprint replaces
the old one, and the change is written to the audit log (old and new fingerprint, who, which template).

A template may use only the placeholders this system supplies (candidate_name, email, contact, designation, notice_period,
duration, compensation, date_of_issuance, template_ref) and no hard-typed CIN. Windows line endings (CRLF) in a file are
converted to plain ones in place. Drafts made from the old text must be regenerated; they cannot be edited any more.
Needs the database OWNER login (POSTGRES_PASSWORD in .env), so it runs on your laptop, not in the containers."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import sys
from pathlib import Path

from psycopg2.extras import RealDictCursor

from core import audit, rules
from core import templates as tpl
from core.config import load_settings
from core.db import connect_owner


def publish(conn, root: Path, *, actor: str, dry_run: bool = False) -> list[dict]:
    """Returns one result per LIVE master: {org, type, state, ...}. state is UNCHANGED, UPDATED or REFUSED (with a reason)."""
    dictionary = tpl.dictionary_names(conn)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT master_id, org_id, letter_type, version_num, storage_path, file_sha256, required_tokens "
                    "FROM template_masters WHERE status = 'LIVE' ORDER BY org_id, letter_type")
        masters = list(cur.fetchall())
    results = []
    for m in masters:
        res = {"org": m["org_id"], "type": m["letter_type"], "path": m["storage_path"], "state": "UNCHANGED", "why": ""}
        results.append(res)
        try:
            path = tpl._resolve_path(m["storage_path"], root)
            data = path.read_bytes()
        except (tpl.TemplateIntegrityError, OSError):
            res.update(state="REFUSED", why="the file is missing")
            continue
        fixed_endings = b"\r\n" in data
        data = data.replace(b"\r\n", b"\n")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            res.update(state="REFUSED", why="the file is not valid UTF-8 text")
            continue
        new_sha = hashlib.sha256(data).hexdigest()
        if new_sha == m["file_sha256"] and not fixed_endings:
            continue
        try:
            if tpl._CIN_LITERAL.search(text):
                raise tpl.TemplateSyntaxError("it contains a hard-typed CIN; the registry holds identifiers")
            tokens, uses_table = tpl.scan(tpl.normalise(text), dictionary)
            unknown = tokens - rules.SUPPLIED_TOKENS
            if unknown:
                raise tpl.TemplateSyntaxError(f"it uses placeholders this system cannot fill: {sorted(unknown)}")
        except tpl.TemplateError as exc:
            res.update(state="REFUSED", why=str(exc))
            continue
        res.update(state="UPDATED", old=m["file_sha256"][:12], new=new_sha[:12], tokens=sorted(tokens),
                   why="line endings fixed" if fixed_endings and new_sha == m["file_sha256"] else "")
        if dry_run:
            continue
        if fixed_endings:
            path.write_bytes(data)
        if new_sha != m["file_sha256"]:
            with conn, conn.cursor() as cur:
                cur.execute("UPDATE template_masters SET file_sha256 = %s, required_tokens = %s, published_at = now(), "
                            "reason_code = 'OTHER', reason_note = %s WHERE master_id = %s",
                            (new_sha, sorted(tokens), "re-published after the template file was edited (demo: in place)", m["master_id"]))
            audit.record(conn, actor=actor, action="template_republished", org_id=m["org_id"],
                         detail={"letter_type": m["letter_type"], "old_sha256": m["file_sha256"], "new_sha256": new_sha,
                                 "version": m["version_num"]})
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    ap.add_argument("--root", default=str(tpl.TEMPLATE_ROOT), help="folder that contains templates/ (default: the project folder)")
    args = ap.parse_args()
    s = load_settings()
    if not s.owner_db:
        print("This needs the database owner login (POSTGRES_PASSWORD in .env). Run it on your laptop, not in a container.")
        return 2
    results = publish(connect_owner(s), Path(args.root), actor=f"owner:{getpass.getuser()}", dry_run=args.dry_run)
    for r in results:
        if r["state"] == "UNCHANGED":
            print(f"  unchanged  {r['org']:5s} {r['type']:14s} {r['path']}")
        elif r["state"] == "UPDATED":
            what = f"{r['old']}.. -> {r['new']}..  placeholders: {', '.join(r['tokens'])}" + (f"  ({r['why']})" if r["why"] else "")
            print(f"  {'WOULD UPDATE' if args.dry_run else 'UPDATED'}  {r['org']:5s} {r['type']:14s} {r['path']}\n             {what}")
        else:
            print(f"  REFUSED    {r['org']:5s} {r['type']:14s} {r['path']}: {r['why']}")
    n_upd = sum(r["state"] == "UPDATED" for r in results)
    n_ref = sum(r["state"] == "REFUSED" for r in results)
    print(f"\n{len(results)} live templates: {n_upd} {'would be ' if args.dry_run else ''}updated, {n_ref} refused, "
          f"{len(results) - n_upd - n_ref} unchanged.")
    if n_upd and not args.dry_run:
        print("Next: docker compose build ; docker compose up -d   (so the app uses the new text). Regenerate drafts made from the old text.")
    return 1 if n_ref else 0


if __name__ == "__main__":
    sys.exit(main())
