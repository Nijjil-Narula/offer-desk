"""Test of the Fluent Bit masking filter with FAKE log lines (no real data).

    python extras/fluent-bit/test_mask.py

Runs the real mask.lua through the real filters.conf in a throw-away Fluent Bit container, feeding it fake Docker log lines, and checks:
the one-time link token, e-mail addresses and 10-digit phone numbers are gone from the output; ordinary text, shorter and longer
numbers are left alone; and (negative case) the same lines WITHOUT the filter do show the secrets, so the test cannot pass by accident."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMG = "fluent/fluent-bit@sha256:945b0bdb80ff2886cebedbfa5130d0856877320368b7d9bd0431512907b75177"
PASSED = FAILED = 0

TOKEN = "AbC123-secretTOKEN_xyz9"
LINES = [
    f'172.23.0.1 - - [04/Dec/2026:10:00:00 +0000] "GET /portal/t/{TOKEN}?x=1 HTTP/1.1" 200 12',
    '[client 10.0.0.5] ModSecurity: Access denied [uri "/portal/t/ZZtoken-9999"] [hostname "x"]',
    "sent the offer email to jane.doe+work@example.org about her offer",
    "contact: Ops.Team@a-pag.org, backup carol@example.co.uk",
    "candidate phone 7123456789 was verified",
    "call +44 7123456789 please",
    "order 123456789 (9 digits) and 12345678901 (11 digits) are not phone numbers",
    "nothing sensitive in this line at all",
]


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def run(conf: str, indir: Path) -> str:
    cmd = ["docker", "run", "--rm", "--name", "fb-mask-test",
           "-v", f"{indir}:/in:ro",
           "-v", f"{HERE / 'mask.lua'}:/fluent-bit/etc/mask.lua:ro",
           "-v", f"{HERE / 'filters.conf'}:/fluent-bit/etc/filters.conf:ro",
           "-v", f"{HERE / 'parsers.conf'}:/fluent-bit/etc/parsers.conf:ro",
           "-v", f"{HERE / conf}:/fluent-bit/etc/test.conf:ro",
           IMG, "/fluent-bit/bin/fluent-bit", "-c", "/fluent-bit/etc/test.conf"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return r.stdout
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "rm", "-f", "fb-mask-test"], capture_output=True)
        return (exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else exc.stdout) or ""


def logs_of(out: str) -> list[str]:
    got = []
    for l in out.splitlines():
        if l.startswith("{"):
            try:
                got.append(json.loads(l)["log"].rstrip("\n"))
            except (ValueError, KeyError):
                pass
    return got


def main() -> int:
    if subprocess.run(["docker", "version"], capture_output=True).returncode != 0:
        print("  SKIP  Docker is not available")
        return 0
    work = Path(tempfile.mkdtemp(prefix="fbtest-"))
    try:
        with open(work / "abc-json.log", "w", encoding="utf-8", newline="\n") as f:
            for i, line in enumerate(LINES):
                f.write(json.dumps({"log": line + "\n", "stream": "stdout", "time": f"2026-12-04T10:00:0{i}.000000000Z"}) + "\n")
        print("1. With the masking filter (the real filters.conf)")
        out = run("test.conf", work)
        got = logs_of(out)
        joined = "\n".join(got)
        check("all fake lines came through", len(got) == len(LINES), f"{len(got)} of {len(LINES)}; output: {out[-300:]}")
        check("the one-time link token is masked", TOKEN not in joined and "ZZtoken-9999" not in joined and "/portal/t/***" in joined, joined)
        check("only the token was cut: the rest of the URL is kept", "GET /portal/t/***?x=1 HTTP/1.1" in joined and '[uri "/portal/t/***"]' in joined, joined)
        check("e-mail addresses are masked", "example.org" not in joined and "a-pag.org" not in joined and "example.co.uk" not in joined and "<email>" in joined, joined)
        check("10-digit phone numbers are masked", "7123456789" not in joined and "<phone>" in joined, joined)
        check("a 9-digit and an 11-digit number are left alone (not phones)", "123456789 (9 digits)" in joined and "12345678901 (11 digits)" in joined, joined)
        check("a harmless line is unchanged", "nothing sensitive in this line at all" in got, joined)
        print("\n2. NEGATIVE: the same lines without the filter (proves the test can fail)")
        out = run("test-nofilter.conf", work)
        joined2 = "\n".join(logs_of(out))
        check("without the filter the token, an e-mail and a phone number ARE visible", TOKEN in joined2 and "jane.doe+work@example.org" in joined2 and "7123456789" in joined2, joined2[:200])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
