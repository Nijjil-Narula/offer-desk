"""Set or change values in .env safely (replaces a key that is already there, never creates a duplicate, keeps every other line,
comment, and the file's line endings):

    .\\venv\\Scripts\\python.exe -m scripts.set_env PORTAL_BASE_URL=https://mydevice.tail1234.ts.net STAFF_PUBLIC_ORIGIN=https://mydevice.tail1234.ts.net:8443

A copy of the old file is kept as .env.before-set-env-<time> first. Values are never printed (only the names)."""
from __future__ import annotations

import shutil
import sys
from datetime import datetime
from pathlib import Path

from scripts.vault_bootstrap import ROOT, set_env


def main(argv: list[str]) -> int:
    pairs = {}
    for a in argv:
        if "=" not in a or not a.split("=", 1)[0].replace("_", "").isalnum() or a.startswith("="):
            print(f"Not a KEY=value pair: {a.split('=')[0][:30]!r}")
            return 2
        k, v = a.split("=", 1)
        if "\n" in v or "\r" in v:
            print(f"The value of {k} contains a line break")
            return 2
        pairs[k] = v
    if not pairs:
        print(__doc__)
        return 2
    env = ROOT / ".env"
    if env.is_file():
        shutil.copyfile(env, env.with_name(f".env.before-set-env-{datetime.now():%Y%m%d-%H%M%S}"))
    set_env(env, pairs)
    print("Updated .env: " + ", ".join(pairs))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
