"""Create the OpenBao auto-unseal key (static seal): 32 random bytes written as 64 hex characters.

    python -m scripts.gen_seal_key                 (writes secrets/seal/unseal.key; refuses to overwrite an existing one)
    python -m scripts.gen_seal_key --out DIR       (another folder; the file is always DIR/unseal.key)
    python -m scripts.gen_seal_key --ci-readable   (CI ONLY: world-readable throw-away key; refuses unless CI=true is set, as GitHub Actions does)

OpenBao reads this file at start-up (vault/config/vault.hcl, `seal "static"`) and unseals itself: no unseal key in .env, no helper
container. WHOSE secret it is: whoever holds this file (or a copy of it) can open the Vault data. Therefore:
  * it is NEVER printed, never put in .env, and secrets/ is in .gitignore and .dockerignore
  * put ONE copy in your password manager (open the file, copy the single line), keep the file where it is, and never email it
  * if the key is lost, the Vault data (and so every encrypted case) is lost for good, even from backups
--ci-readable exists because on a Linux CI runner the key is owned by the runner user (mode 0600) and the OpenBao container runs as another
user (uid 100), so it could not read it ("permission denied", vault restarting). It is for throw-away keys on a CI runner only: it refuses to run
unless the environment says CI=true. Laptop and Azure keys stay 0600 (Azure: a tmpfs folder, extras/vtpm).
The key is generated here, never by hand. 64 hex characters = 32 bytes, the size AES-256 needs (checked by seal_check.py)."""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY_BYTES = 32


def generate(out_dir: Path, force: bool = False, ci_readable: bool = False) -> Path:
    if ci_readable and os.environ.get("CI", "").lower() != "true":
        raise PermissionError("--ci-readable is for CI runners only (it needs CI=true in the environment). A real key must stay private (mode 0600).")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "unseal.key"
    if path.exists() and not force:
        raise FileExistsError(f"{path} already exists. A NEW key would lock you out of existing Vault data; remove the file yourself only if you are sure.")
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)      # created private from the first byte
    with os.fdopen(fd, "w", encoding="ascii", newline="") as f:
        f.write(secrets.token_bytes(KEY_BYTES).hex())                    # no trailing newline
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o644 if ci_readable else 0o600)                  # Windows ignores most of this; Linux/Mac honour it
        if ci_readable:
            os.chmod(out_dir, 0o755)                                     # the container user must be able to enter the folder too
    except OSError:
        pass
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "secrets" / "seal"))
    ap.add_argument("--force", action="store_true", help="replace an existing key (DANGEROUS: existing Vault data cannot be opened with the new one)")
    ap.add_argument("--ci-readable", action="store_true", help="CI ONLY (needs CI=true): make the throw-away key readable by the OpenBao container user")
    a = ap.parse_args()
    try:
        p = generate(Path(a.out), a.force, a.ci_readable)
    except (FileExistsError, PermissionError) as exc:
        print(f"Stopped: {exc}")
        return 1
    print(f"Created {p} (32 random bytes, 64 hex characters; the key itself is not shown).")
    print("Now: open that file, copy its single line into your password manager (once), and keep the file where it is.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
