"""Self-check for scripts/anchor_audit.py. Synthetic data only, in a TEMPORARY database (the real audit table is never touched).

    venv\\Scripts\\python.exe -m scripts.anchor_check          (needs the stack up: Postgres on 127.0.0.1:5432 and OpenBao)

Creates a throw-away database with the real audit_log table (from the migration), writes synthetic audit rows, then proves: anchor + verify pass;
tampering with an old row, deleting the last rows, editing the anchor file, stripping or faking a signature are each caught; no anchor line holds
personal data; the off-box copies (dir and a local git clone) work; the temporary database is dropped at the end."""
from __future__ import annotations

import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg2

from core import audit
from core.config import load_settings
from scripts import anchor_audit as A

ROOT = Path(__file__).resolve().parent.parent
PASSED = FAILED = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def schema_sql() -> str:
    text = (ROOT / "db" / "migrations" / "001_schema.sql").read_text(encoding="utf-8")
    start = text.index("CREATE TABLE audit_log (")
    end_marker = "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();"
    return text[start:text.index(end_marker) + len(end_marker)]


def main() -> int:
    s = load_settings()
    if s.owner_db is None:
        print("  SKIP  no owner database credentials in .env")
        return 0
    name = "anchorcheck_" + secrets.token_hex(4)
    admin = psycopg2.connect(**{**s.owner_db, "dbname": "postgres"})
    admin.autocommit = True
    admin.cursor().execute(f'CREATE DATABASE "{name}"')
    conn = psycopg2.connect(**{**s.owner_db, "dbname": name})
    work = Path(tempfile.mkdtemp(prefix="anchorcheck-"))
    try:
        with conn, conn.cursor() as cur:
            cur.execute(schema_sql())
        tr = A.Transit(s.vault_addr, s.vault_token)
        out: list[str] = []
        say = out.append
        f1 = work / "local" / A.FILE_NAME
        remote_dir = work / "remote"
        remote_dir.mkdir()
        spec = f"dir:{remote_dir}"

        def add_rows(k: int) -> None:
            for i in range(k):
                audit.record(conn, actor="anchorcheck@local", action="synthetic_event", detail={"n": i})

        def tamper(sql: str, *params) -> None:           # the owner switches the append-only triggers off for this session, as an attacker with owner access could
            with conn, conn.cursor() as cur:
                cur.execute("SET LOCAL session_replication_role = replica")
                cur.execute(sql, params)

        def verify(file: Path = f1) -> tuple[bool, str]:
            out.clear()
            ok = A.do_verify(conn, tr, file, say=say)
            return ok, "\n".join(out)

        print("1. Anchor, then verify")
        add_rows(5)
        code = A.do_anchor(conn, tr, f1, spec, say=say)
        rec1 = json.loads(A.read_lines(f1)[-1])
        check("an anchor is written, signed, and copied off-box (exit 0)", code == 0 and rec1["signature"] and (remote_dir / A.FILE_NAME).read_text() == f1.read_text(), f"code={code}")
        check("it records count, max id and chain tip of the live table", rec1["row_count"] == 5 and rec1["max_id"] == 5 and rec1["chain_ok"] is True)
        ok, txt = verify()
        check("verify passes", ok, txt)
        ok, txt = verify(remote_dir / A.FILE_NAME)
        check("verify passes from the off-box copy too", ok, txt)

        print("\n2. More rows, anchor again")
        add_rows(3)
        code = A.do_anchor(conn, tr, f1, spec, say=say)
        rec2 = json.loads(A.read_lines(f1)[-1])
        check("the second anchor links to the first", code == 0 and rec2["prev_anchor_hash"] == rec1["anchor_hash"] and rec2["max_id"] == 8)
        ok, txt = verify()
        check("verify passes for both anchors", ok and txt.count("OK") >= 2, txt)

        print("\n3. Tamper: change one old audit row's hash")
        with conn, conn.cursor() as cur:
            cur.execute("SELECT row_hash FROM audit_log WHERE id = 2")
            good = cur.fetchone()[0]
        tamper("UPDATE audit_log SET row_hash = %s WHERE id = 2", "a" * 64)
        ok, txt = verify()
        lines = [l for l in txt.splitlines() if l.startswith("anchor")]
        check("verify FAILS", not ok, txt)
        check("...on the anchors that cover that row (live chain broken at row 2)", all("live chain broken at row 2" in l for l in lines[:2]), txt)
        broken = work / "broken" / A.FILE_NAME
        code = A.do_anchor(conn, tr, broken, spec, say=say)
        check("anchoring a broken chain still writes a line marked chain_ok=false and exits non-zero",
              code == 1 and json.loads(A.read_lines(broken)[-1])["chain_ok"] is False, f"code={code}")
        tamper("UPDATE audit_log SET row_hash = %s WHERE id = 2", good)
        ok, txt = verify()
        check("after restoring the row, verify passes again", ok, txt)

        print("\n4. Tamper: delete the last rows")
        with conn, conn.cursor() as cur:
            cur.execute("SELECT id, ts, actor, action, case_id, org_id, detail, device_fp, ip, prev_hash, row_hash FROM audit_log WHERE id > 6 ORDER BY id")
            saved = cur.fetchall()
        tamper("DELETE FROM audit_log WHERE id > 6")
        ok, txt = verify()
        lines = [l for l in txt.splitlines() if l.startswith("anchor")]
        check("verify FAILS on max_id / row_count of the anchor that covers them", not ok and "row_count lower" in lines[1] and "max_id missing" in lines[1], txt)
        check("the earlier anchor (rows 1-5) is still fine", lines[0].endswith("OK"), txt)
        with conn, conn.cursor() as cur:
            cur.execute("SET LOCAL session_replication_role = replica")
            for row in saved:
                cur.execute("INSERT INTO audit_log (id, ts, actor, action, case_id, org_id, detail, device_fp, ip, prev_hash, row_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", row)
        ok, txt = verify()
        check("after restoring the rows, verify passes again", ok and audit.verify_chain(conn)[0], txt)

        print("\n5. Tamper with the anchor file")
        original = f1.read_text()
        first = json.loads(A.read_lines(f1)[0])
        first["row_count"] = 2                                  # lower the recorded count: hides a later deletion
        edited = original.splitlines()
        edited[0] = json.dumps(first, separators=(",", ":"))
        f1.write_text("\n".join(edited) + "\n")
        ok, txt = verify()
        check("an edited anchor line FAILS on anchor_hash", not ok and "anchor_hash" in txt.splitlines()[0], txt)
        lines0 = original.splitlines()
        sig_stripped = json.loads(lines0[0]); sig_stripped["signature"] = None
        f1.write_text("\n".join([json.dumps(sig_stripped, separators=(",", ":"))] + lines0[1:]) + "\n")
        ok, txt = verify()
        check("a stripped signature FAILS (unless --allow-unsigned)", not ok and "signature missing" in txt, txt)
        fake = json.loads(lines0[0]); fake["signature"] = json.loads(lines0[1])["signature"]
        f1.write_text("\n".join([json.dumps(fake, separators=(",", ":"))] + lines0[1:]) + "\n")
        ok, txt = verify()
        check("a signature copied from another anchor FAILS the signature check", not ok and "signature" in txt.splitlines()[0], txt)
        f1.write_text("\n".join(lines0[1:]) + "\n")
        ok, txt = verify()
        check("removing the first line breaks the chain (prev link)", not ok and "prev link" in txt, txt)
        f1.write_text(original)
        ok, txt = verify()
        check("restored file verifies again", ok, txt)

        print("\n5b. ANCHOR_REMOTE: from .env, from the environment, both, neither")
        spaced = work / "off box copy"                        # a path with spaces
        spaced.mkdir()
        other = work / "other"
        other.mkdir()
        env_file = work / "test.env"
        env_file.write_text(f"X=1\nANCHOR_REMOTE=dir:{spaced}\n", encoding="utf-8")
        empty_env = work / "empty.env"
        empty_env.write_text("X=1\n", encoding="utf-8")
        check("set only in .env: used as written, 'dir:' prefix and spaces kept", A.resolve_remote(env_file, {}) == f"dir:{spaced}")
        check("set only in the environment: used", A.resolve_remote(empty_env, {"ANCHOR_REMOTE": f"dir:{other}"}) == f"dir:{other}")
        check("set in both: the environment wins", A.resolve_remote(env_file, {"ANCHOR_REMOTE": f"dir:{other}"}) == f"dir:{other}")
        check("an empty environment value does not hide .env", A.resolve_remote(env_file, {"ANCHOR_REMOTE": ""}) == f"dir:{spaced}")
        env_file.write_text(f'ANCHOR_REMOTE="git:{spaced}"\n', encoding="utf-8")
        check("quotes around the value are removed but 'git:' stays", A.resolve_remote(env_file, {}) == f"git:{spaced}")
        env_file.write_text(f"ANCHOR_REMOTE=dir:{spaced}\n", encoding="utf-8")
        out.clear()
        code = A.do_anchor(conn, tr, work / "r1" / A.FILE_NAME, A.resolve_remote(env_file, {}), say=say)
        check("the .env value really copies the anchor into the folder with spaces", code == 0 and (spaced / A.FILE_NAME).is_file() and not (other / A.FILE_NAME).exists(), f"code={code}")
        out.clear()
        code = A.do_anchor(conn, tr, work / "r2" / A.FILE_NAME, A.resolve_remote(env_file, {"ANCHOR_REMOTE": f"dir:{other}"}), say=say)
        check("with both set, the copy goes to the environment's folder", code == 0 and (other / A.FILE_NAME).is_file())
        out.clear()
        code = A.do_anchor(conn, tr, work / "r3" / A.FILE_NAME, A.resolve_remote(empty_env, {}), say=say)
        check("set in neither: warning and exit code 3", code == 3 and A.resolve_remote(empty_env, {}) is None and "NO off-box copy" in "\n".join(out), f"code={code}")

        print("\n5c. The off-box copy is healed, or the tool refuses")
        heal_remote = work / "heal_remote"
        heal_remote.mkdir()
        hspec = f"dir:{heal_remote}"
        hl = work / "heal" / A.FILE_NAME
        out.clear()
        c1 = A.do_anchor(conn, tr, hl, hspec, say=say)                  # anchor A: copied
        c2 = A.do_anchor(conn, tr, hl, None, say=say)                   # anchor B: ANCHOR_REMOTE unset -> local only (the gap)
        check("a local-only anchor leaves the copy one line behind", c1 == 0 and c2 == 3 and len(A.read_lines(hl)) == 2 and len(A.read_lines(heal_remote / A.FILE_NAME)) == 1)
        ok, txt = verify(heal_remote / A.FILE_NAME)
        check("the copy alone still verifies (it is a prefix)", ok, txt)
        c3 = A.do_anchor(conn, tr, hl, hspec, say=say)                  # anchor C: the next run copies B and C
        check("the next run with ANCHOR_REMOTE heals the gap: the copy now equals the local file, in order",
              c3 == 0 and A.read_lines(heal_remote / A.FILE_NAME) == A.read_lines(hl) and len(A.read_lines(hl)) == 3)
        ok, txt = verify(heal_remote / A.FILE_NAME)
        check("--verify on the healed copy passes (no prev-link mismatch)", ok and txt.count("OK") >= 3, txt)
        c4 = A.do_anchor(conn, tr, hl, hspec, say=say)
        check("a later run adds exactly one line (no duplicates)", c4 == 0 and len(A.read_lines(heal_remote / A.FILE_NAME)) == 4 and A.read_lines(heal_remote / A.FILE_NAME) == A.read_lines(hl))
        # git mode heals the same way
        gbare, gclone = work / "heal.git", work / "heal_clone"
        subprocess.run(["git", "init", "-q", "--bare", str(gbare)], check=True)
        subprocess.run(["git", "clone", "-q", str(gbare), str(gclone)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(gclone), "checkout", "-q", "-b", "main"], capture_output=True)
        subprocess.run(["git", "-C", str(gclone), "config", "push.autoSetupRemote", "true"], check=True)
        gl = work / "gheal" / A.FILE_NAME
        A.do_anchor(conn, tr, gl, f"git:{gclone}", say=say)
        A.do_anchor(conn, tr, gl, None, say=say)
        code = A.do_anchor(conn, tr, gl, f"git:{gclone}", say=say)
        shown = subprocess.run(["git", "--git-dir", str(gbare), "show", "main:" + A.FILE_NAME], capture_output=True, text=True).stdout.splitlines()
        check("git mode heals a gap too (pushed copy equals the local file)", code == 0 and shown == A.read_lines(gl) and len(shown) == 3, f"code={code} lines={len(shown)}")
        # refusals: never touch a remote that holds something local lacks
        rf = heal_remote / A.FILE_NAME
        before = rf.read_bytes()
        foreign = A.read_lines(broken)[-1]
        with open(rf, "a", encoding="utf-8", newline="\n") as f:
            f.write(foreign + "\n")
        extra_before = rf.read_bytes()
        out.clear()
        code = A.do_anchor(conn, tr, hl, hspec, say=say)
        check("a remote line missing from local: refused (exit 5), names the problem, remote untouched",
              code == 5 and "not in the local file" in "\n".join(out) and rf.read_bytes() == extra_before, f"code={code} {out[-1:]}")
        rf.write_bytes(before)
        lines_r = A.read_lines(rf)
        changed = json.loads(lines_r[0]); changed["row_count"] = changed["row_count"] + 1
        lines_r[0] = json.dumps(changed, separators=(",", ":"))
        rf.write_text("\n".join(lines_r) + "\n", encoding="utf-8", newline="\n")
        changed_bytes = rf.read_bytes()
        out.clear()
        code = A.do_anchor(conn, tr, hl, hspec, say=say)
        check("a remote line with different content: refused (exit 5), remote untouched",
              code == 5 and "DIFFERENT content" in "\n".join(out) and rf.read_bytes() == changed_bytes, f"code={code} {out[-1:]}")

        print("\n6. Privacy, off-box copies, OpenBao down")
        pat = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+|\b\d{10}\b|\+\d[\d ]{8,}")
        keys = {"ts_utc", "max_id", "row_count", "chain_hash", "chain_ok", "prev_anchor_hash", "anchor_hash", "signature"}
        check("no anchor line contains an email, phone number or name; only the 8 expected fields",
              all(not pat.search(l) and set(json.loads(l)) == keys for l in A.read_lines(f1)))
        nobox = work / "nobox" / A.FILE_NAME
        out.clear()
        check("no ANCHOR_REMOTE: warns and exits with the distinct code 3", A.do_anchor(conn, tr, nobox, None, say=say) == 3 and "NO off-box copy" in "\n".join(out))
        out.clear()
        (work / "down_remote").mkdir()
        down = A.do_anchor(conn, A.Transit("http://127.0.0.1:9", "x"), work / "down" / A.FILE_NAME, f"dir:{work / 'down_remote'}", say=say)
        rec = json.loads(A.read_lines(work / "down" / A.FILE_NAME)[-1])
        check("OpenBao unreachable: the line is still written with signature null, and it says so", rec["signature"] is None and "UNSIGNED" in "\n".join(out) and down == 0)
        check("a bad ANCHOR_REMOTE is refused with exit 5", A.do_anchor(conn, tr, work / "bad" / A.FILE_NAME, "dir:" + str(work / "nope"), say=say) == 5)
        bare, clone = work / "bare.git", work / "clone"
        subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
        subprocess.run(["git", "clone", "-q", str(bare), str(clone)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(clone), "checkout", "-q", "-b", "main"], capture_output=True)
        subprocess.run(["git", "-C", str(clone), "config", "push.autoSetupRemote", "true"], check=True)
        code = A.do_anchor(conn, tr, work / "g" / A.FILE_NAME, f"git:{clone}", say=say)
        shown = subprocess.run(["git", "--git-dir", str(bare), "show", "main:" + A.FILE_NAME], capture_output=True, text=True).stdout
        check("git:<separate clone>: committed and pushed inside that clone only", code == 0 and json.loads(shown.splitlines()[-1])["max_id"] == 8, f"code={code} {shown[:80]}")
        check("git:<the Offer Desk repo itself> is refused", A.do_anchor(conn, tr, work / "g2" / A.FILE_NAME, f"git:{ROOT}", say=say) == 5)
        check("...and nothing was written into the Offer Desk folder", not (ROOT / A.FILE_NAME).exists())
        check("the Offer Desk repo got no commit from the test", subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%s"], capture_output=True, text=True).stdout.strip() != "audit anchor " + rec["anchor_hash"][:12])
    finally:
        conn.close()
        admin.cursor().execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
