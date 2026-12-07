"""Anchor the audit-log hash chain outside the database (decision D5).

    python -m scripts.anchor_audit                 write one anchor line (and copy it off-box, see ANCHOR_REMOTE)
    python -m scripts.anchor_audit --verify        check every anchor against the live audit table
    python -m scripts.anchor_audit --verify --from [PATH]   same, reading the off-box copy (PATH, or ANCHOR_REMOTE's)
    python -m scripts.anchor_audit --loop 60       anchor every 60 minutes, in the foreground

An anchor line holds only counts and hashes (no personal data): ts_utc, max_id, row_count, chain_hash, chain_ok, prev_anchor_hash,
anchor_hash (SHA-256 of those fields, so the file is itself a chain) and signature (OpenBao Transit ed25519 key 'audit-anchor' over
anchor_hash; null if OpenBao was unreachable). The file is anchors/audit-anchors.jsonl.
ANCHOR_REMOTE (environment, else a line in .env; the environment wins): dir:<folder> (USB or synced folder) or git:<path of a SEPARATE local clone> (commit + push happen only inside that clone).
Exit codes: 0 ok, 1 chain broken / verify mismatch, 2 cannot run, 3 no off-box copy configured, 5 off-box copy failed.
Not covered: nothing here is write-once. Someone who controls BOTH the database owner and the anchor locations can rewrite history."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from core import audit  # noqa: E402

FILE_NAME = "audit-anchors.jsonl"
ANCHOR_FILE = ROOT / "anchors" / FILE_NAME
ZERO = "0" * 64
HASHED = ("ts_utc", "max_id", "row_count", "chain_hash", "chain_ok", "prev_anchor_hash")
KEY = os.environ.get("ANCHOR_KEY", "audit-anchor")


class AnchorError(Exception):
    pass


def hash_of(rec: dict) -> str:
    return hashlib.sha256(json.dumps({k: rec[k] for k in HASHED}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ---------------------------------------------------------------------------------------------------------------- OpenBao Transit
class Transit:
    def __init__(self, addr: str, token: str):
        self.addr, self.token = addr.rstrip("/"), token

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(f"{self.addr}/v1/{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Token": self.token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise AnchorError(f"OpenBao answered {e.code} for {path}") from None
        except (urllib.error.URLError, OSError, ValueError):
            raise AnchorError("OpenBao is not reachable") from None

    def ensure_key(self) -> None:
        try:
            self.call("GET", f"transit/keys/{KEY}")
        except AnchorError:
            self.call("POST", f"transit/keys/{KEY}", {"type": "ed25519"})

    def sign(self, digest: str) -> str:
        return self.call("POST", f"transit/sign/{KEY}", {"input": base64.b64encode(digest.encode()).decode()})["data"]["signature"]

    def valid(self, digest: str, signature: str) -> bool:
        return bool(self.call("POST", f"transit/verify/{KEY}", {"input": base64.b64encode(digest.encode()).decode(), "signature": signature})["data"]["valid"])


# ---------------------------------------------------------------------------------------------------------------- database (read only)
def open_db():
    from core.config import load_settings
    from core.db import connect_app
    s = load_settings()
    return connect_app(s), Transit(s.vault_addr, s.vault_token)


def snapshot(conn) -> tuple[int, int, str]:
    """(row_count, max_id, latest chain hash): nothing else is read."""
    with conn.cursor() as cur:
        cur.execute("SELECT count(*), coalesce(max(id), 0) FROM audit_log")
        n, mx = cur.fetchone()
        cur.execute("SELECT row_hash FROM audit_log WHERE id = %s", (mx,))
        row = cur.fetchone()
    conn.rollback()
    return int(n), int(mx), (row[0] if row else ZERO)


def read_lines(path: Path) -> list[str]:
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()] if path.is_file() else []


# ---------------------------------------------------------------------------------------------------------------- off-box copy
def missing_lines(local: list[str], remote: list[str]) -> list[str]:
    """The local lines the remote lacks, when the remote is a prefix of local. Otherwise refuse: remote lines are never deleted or rewritten."""
    for i, r in enumerate(remote):
        if i < len(local) and local[i] == r:
            continue
        try:
            h = json.loads(r)["anchor_hash"]
        except (ValueError, KeyError, TypeError):
            h = "unreadable"
        same_hash = [j + 1 for j, x in enumerate(local) if h != "unreadable" and json.loads(x).get("anchor_hash") == h]
        if same_hash and local[same_hash[0] - 1] != r:
            why = f"has the same anchor_hash as local line {same_hash[0]} but DIFFERENT content"
        elif same_hash:
            why = f"is local line {same_hash[0]}, but local has other lines before it that the copy lacks (order differs)"
        else:
            why = "is not in the local file"
        raise AnchorError(f"the off-box copy has line {i + 1} (anchor {h[:12]}) that {why}; refusing to touch the copy. Resolve by hand")
    return local[len(remote):]


def push_remote(line: str, spec: str, local: Path) -> None:
    """Bring the off-box copy up to the local file: append the missing lines in order (this also heals a gap left by a run without ANCHOR_REMOTE)."""
    kind, _, target = spec.partition(":")
    folder = Path(target)
    if kind not in ("dir", "git") or not target:
        raise AnchorError("ANCHOR_REMOTE must look like dir:<folder> or git:<path of a separate clone>")
    if not folder.is_dir():
        raise AnchorError(f"ANCHOR_REMOTE folder does not exist: {folder}")
    if kind == "git":
        top = subprocess.run(["git", "-C", str(folder), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
        if top.returncode != 0:
            raise AnchorError("ANCHOR_REMOTE git path is not a git clone")
        if Path(top.stdout.strip()).resolve() == ROOT.resolve():
            raise AnchorError("ANCHOR_REMOTE must be a SEPARATE clone, never the Offer Desk repository")
    dest = folder / FILE_NAME
    missing = missing_lines(read_lines(local), read_lines(dest))
    if not missing:
        return
    text = dest.read_text(encoding="utf-8") if dest.exists() else ""
    with open(dest, "a", encoding="utf-8", newline="\n") as f:
        f.write(("" if not text or text.endswith("\n") else "\n") + "".join(ln + "\n" for ln in missing))
    if kind == "git":
        env = dict(os.environ, GIT_AUTHOR_NAME="offerdesk-anchor", GIT_COMMITTER_NAME="offerdesk-anchor",
                   GIT_AUTHOR_EMAIL="anchor@localhost", GIT_COMMITTER_EMAIL="anchor@localhost")
        for cmd in (["add", FILE_NAME], ["commit", "-q", "-m", "audit anchor " + json.loads(missing[-1])["anchor_hash"][:12]], ["push", "-q"]):
            r = subprocess.run(["git", "-C", str(folder), *cmd], capture_output=True, text=True, env=env)
            if r.returncode != 0:
                raise AnchorError(f"git {cmd[0]} failed in the anchor clone")


# ---------------------------------------------------------------------------------------------------------------- anchor
def do_anchor(conn, transit: Transit, file: Path = ANCHOR_FILE, remote: str | None = None, say=print) -> int:
    chain_ok, _, bad_id = audit.verify_chain(conn)
    conn.rollback()
    n, mx, tip = snapshot(conn)
    lines = read_lines(file)
    prev = json.loads(lines[-1])["anchor_hash"] if lines else ZERO
    rec = {"ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "max_id": mx, "row_count": n, "chain_hash": tip,
           "chain_ok": chain_ok, "prev_anchor_hash": prev}
    rec["anchor_hash"] = hash_of(rec)
    try:
        transit.ensure_key()
        rec["signature"] = transit.sign(rec["anchor_hash"])
    except AnchorError as exc:
        rec["signature"] = None
        say(f"WARNING: {exc}: the anchor was written UNSIGNED (signature null).")
    line = json.dumps(rec, separators=(",", ":"))
    file.parent.mkdir(parents=True, exist_ok=True)
    with open(file, "a", encoding="utf-8", newline="\n") as f:
        f.write(line + "\n")
    say(f"anchor written: rows={n} max_id={mx} chain_ok={chain_ok} hash={rec['anchor_hash'][:16]}... -> {file}")
    code = 0
    if not chain_ok:
        say(f"CHAIN IS BROKEN (first bad audit row id {bad_id}). The anchor says chain_ok=false.")
        code = 1
    if not remote:
        say("WARNING: ANCHOR_REMOTE is not set: NO off-box copy exists. Set ANCHOR_REMOTE=dir:<folder> or git:<separate clone>.")
        return code or 3
    try:
        push_remote(line, remote, file)
        say(f"off-box copy written ({remote.split(':', 1)[0]})")
    except AnchorError as exc:
        say(f"ERROR: off-box copy failed: {exc}")
        return code or 5
    return code


# ---------------------------------------------------------------------------------------------------------------- verify
def do_verify(conn, transit: Transit, file: Path, allow_unsigned: bool = False, say=print) -> bool:
    lines = read_lines(file)
    if not lines:
        say(f"no anchors found in {file}")
        return False
    live_ok, _, bad_id = audit.verify_chain(conn)
    conn.rollback()
    all_ok, prev = True, ZERO
    for i, raw in enumerate(lines, 1):
        bad: list[str] = []
        try:
            rec = json.loads(raw)
            if hash_of(rec) != rec.get("anchor_hash"):
                bad.append("anchor_hash")
            if rec.get("prev_anchor_hash") != prev:
                bad.append("prev link")
            prev = rec.get("anchor_hash", "")
            sig = rec.get("signature")
            if sig is None:
                if not allow_unsigned:
                    bad.append("signature missing")
            else:
                try:
                    if not transit.valid(rec["anchor_hash"], sig):
                        bad.append("signature")
                except AnchorError as exc:
                    bad.append(f"signature ({exc})")
            if rec.get("chain_ok") is not True:
                bad.append("anchored as chain_ok=false")
            mx, n = int(rec["max_id"]), int(rec["row_count"])
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM audit_log")
                live_n = cur.fetchone()[0]
                cur.execute("SELECT row_hash FROM audit_log WHERE id = %s", (mx,))
                row = cur.fetchone()
            conn.rollback()
            if mx > 0 and (row is None or row[0] != rec["chain_hash"]):
                bad.append("live row max_id missing or hash changed")
            if live_n < n:
                bad.append(f"row_count lower ({live_n} < {n})")
            if not live_ok and bad_id is not None and bad_id <= mx:
                bad.append(f"live chain broken at row {bad_id}")
        except (ValueError, KeyError, TypeError):
            bad.append("unreadable line")
            rec = {}
        if bad:
            all_ok = False
        say(f"anchor {i:>3}  {rec.get('ts_utc', '?'):<20} max_id={rec.get('max_id', '?')} rows={rec.get('row_count', '?')}  " + ("OK" if not bad else "MISMATCH: " + ", ".join(bad)))
    say(f"{len(lines)} anchors checked: " + ("ALL OK" if all_ok else "MISMATCH FOUND"))
    return all_ok


def resolve_remote(env_file: Path = ROOT / ".env", environ=None) -> str | None:
    """ANCHOR_REMOTE from the environment, else from .env (the environment wins). Returned as written: 'dir:' or 'git:' stay, spaces in the path stay."""
    environ = os.environ if environ is None else environ
    if (environ.get("ANCHOR_REMOTE") or "").strip():
        return environ["ANCHOR_REMOTE"].strip()
    from scripts.vault_bootstrap import read_env
    return read_env(env_file).get("ANCHOR_REMOTE", "").strip() or None


def remote_file(spec: str | None, given: str | None) -> Path:
    if given and given != "remote":
        p = Path(given)
        return p / FILE_NAME if p.is_dir() else p
    if spec and ":" in spec:
        return Path(spec.split(":", 1)[1]) / FILE_NAME
    raise AnchorError("--from needs a path, or ANCHOR_REMOTE set")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--from", dest="src", nargs="?", const="remote", help="with --verify: read this file/folder (default: the ANCHOR_REMOTE copy)")
    ap.add_argument("--allow-unsigned", action="store_true", help="with --verify: accept anchors written while OpenBao was down")
    ap.add_argument("--loop", type=float, metavar="MINUTES", help="anchor every N minutes, in the foreground")
    a = ap.parse_args(argv)
    remote = resolve_remote()
    try:
        conn, transit = open_db()
    except Exception as exc:                      # settings, database
        print(f"Cannot start: {exc}")
        return 2
    try:
        if a.verify:
            return 0 if do_verify(conn, transit, remote_file(remote, a.src) if a.src else ANCHOR_FILE, a.allow_unsigned) else 1
        if a.loop:
            while True:
                code = do_anchor(conn, transit, remote=remote)
                print(f"(next anchor in {a.loop:g} minutes; last exit code {code})", flush=True)
                time.sleep(a.loop * 60)
        return do_anchor(conn, transit, remote=remote)
    except AnchorError as exc:
        print(f"Cannot run: {exc}")
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
