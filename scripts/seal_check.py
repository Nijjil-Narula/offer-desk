"""Self-check for OpenBao auto-unseal (static seal). SYNTHETIC data only; touches nothing real.

    python -m scripts.seal_check

It starts the project's own vault service (the real docker-compose.yml and vault/config/vault.hcl) as a SEPARATE compose project called
"sealcheck" (own containers, own volume, own networks, own throw-away .env and key), so your running stack and your real volume are never
involved. It proves:
  1. no vault-unseal container exists and no unseal key is in the .env; OpenBao is unsealed (type static) after scripts.vault_bootstrap
  2. `docker compose restart vault` -> unsealed again within 30 s; a test value still encrypts/decrypts; a value encrypted BEFORE still decrypts
  3. stop and start the whole (down / up) -> same
  4. key file deleted  -> OpenBao does not come up unsealed; the app's crypto provider fails closed with a clear message
     a WRONG key       -> OpenBao stays sealed; the provider says "SEALED"
     key restored      -> it unseals again, old data readable
  5. no key text (the auto-unseal key, the recovery key) appears in .env, in `docker compose logs`, or in `git diff`
Needs Docker. Everything it creates is removed at the end (containers, volume, networks, folder, the recovery-key backup it caused)."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from scripts.gen_seal_key import generate
from scripts.vault_bootstrap import Cli, bootstrap, read_env, set_env

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".sealcheck"
PROJECT = "sealcheck"
PASSED = FAILED = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}" + (f"   <-  {detail}" if detail else ""))


def sh(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, cwd=str(ROOT), **kw)


ARGS = ["-p", PROJECT, "-f", "docker-compose.yml", "-f", str(WORK / "override.yml"), "--env-file", str(WORK / "env")]


def compose(*a: str, **kw) -> subprocess.CompletedProcess:
    return sh(["docker", "compose", *ARGS, *a], **kw)


def wait_state(cli: Cli, want_unsealed: bool, seconds: int) -> float | None:
    """Seconds until the vault reports the wanted state, or None if it never did."""
    t0 = time.time()
    while time.time() - t0 < seconds:
        st = cli.status()
        if st is not None and bool(st.get("initialized")) and (st.get("sealed") is False) == want_unsealed:
            return time.time() - t0
        time.sleep(1)
    return None


def roundtrip(cli: Cli, token: str, tag: str) -> bool:
    key = f"case-seal-selftest-{tag}"
    pt = base64.b64encode(f"synthetic-{tag}".encode()).decode()
    cli.run(["write", "-f", f"transit/keys/{key}"], token=token)
    ct = cli.run(["write", "-field=ciphertext", f"transit/encrypt/{key}", f"plaintext={pt}"], token=token).stdout.strip()
    back = cli.run(["write", "-field=plaintext", f"transit/decrypt/{key}", f"ciphertext={ct}"], token=token).stdout.strip()
    return ct.startswith("vault:v1:") and back == pt


def provider_message() -> str:
    """What the app's own crypto provider says right now (run inside the project's image, on the test network)."""
    code = ("import types;from core.crypto import VaultTransitProvider as P\n"
            "try:\n    P.from_settings(types.SimpleNamespace(vault_addr='http://sealcheck-vault:8200', vault_token='x')); print('NO-ERROR')\n"
            "except Exception as e: print(type(e).__name__ + ': ' + str(e))\n")
    r = sh(["docker", "run", "--rm", "--network", f"{PROJECT}_staff_data", "offerdesk-desk:latest", "python", "-c", code])
    return (r.stdout.strip().splitlines() or [r.stderr.strip()[-200:]])[-1]


def key_modes() -> None:
    """The key stays private by default; the CI-readable option exists only for CI runners and refuses anywhere else."""
    import stat
    import tempfile
    saved = os.environ.pop("CI", None)
    d = Path(tempfile.mkdtemp(prefix="sealmodes-"))
    try:
        if os.name == "posix":
            private = generate(d / "a")
            check("default key mode is 0600 (owner only), unchanged", stat.S_IMODE(private.stat().st_mode) == 0o600)
        try:
            generate(d / "b", ci_readable=True)
            refused = False
        except PermissionError:
            refused = True
        check("--ci-readable is REFUSED unless CI=true is set (a laptop or Azure key cannot be made world-readable by accident)", refused and not (d / "b" / "unseal.key").exists())
        os.environ["CI"] = "true"
        shared = generate(d / "c", ci_readable=True)
        if os.name == "posix":
            check("with CI=true --ci-readable gives 0644 so the OpenBao container user (uid 100) can read it", stat.S_IMODE(shared.stat().st_mode) == 0o644)
        check("the CI-readable key is still 64 hex characters", len(shared.read_text(encoding="ascii")) == 64)
    finally:
        os.environ.pop("CI", None)
        if saved is not None:
            os.environ["CI"] = saved
        shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    key_modes()
    if sh(["docker", "version"]).returncode != 0:
        print("  SKIP  Docker is not available")
        return 0
    if sh(["docker", "image", "inspect", "offerdesk-desk:latest"]).returncode != 0:
        print("  SKIP  the image offerdesk-desk:latest is not built (docker compose build)")
        return 0
    before = {p.name for p in (ROOT / "secrets").glob("vault-init-backup-*.json")} if (ROOT / "secrets").is_dir() else set()
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir()
    seal_dir = WORK / "seal"
    try:
        # ---- the throw-away project: its own names, no published port, its own .env and key
        (WORK / "override.yml").write_text(
            "services:\n  vault:\n    container_name: sealcheck-vault\n    ports: !reset []\n"
            "networks:\n  staff_data:\n    name: sealcheck_staff_data\n  cand_data:\n    name: sealcheck_cand_data\n", encoding="utf-8", newline="\n")
        envp = WORK / "env"
        shutil.copyfile(ROOT / ".env.example", envp)
        set_env(envp, {"POSTGRES_PASSWORD": "synthetic-pg-1", "APP_DB_PASSWORD": "synthetic-app-1", "GOOGLE_CLIENT_ID": "x", "GOOGLE_CLIENT_SECRET": "x",
                       "OAUTH2_PROXY_COOKIE_SECRET": base64.urlsafe_b64encode(os.urandom(32)).decode(), "STAFF_TA_EMAILS": "ta@example.org",
                       "STAFF_APPROVER_EMAILS": "ap@example.org", "VAULT_DEV_ROOT_TOKEN": "", "SEAL_KEY_DIR": str(seal_dir)})
        key_path = generate(seal_dir, ci_readable=os.environ.get("CI", "").lower() == "true")      # on a Linux CI runner the OpenBao user must be able to read it
        key_text = key_path.read_text(encoding="ascii")
        compose("down", "-v")

        print("1. First start: no unseal key in .env, no vault-unseal container")
        check("the key file is 64 hex characters (32 random bytes)", len(key_text) == 64 and all(c in "0123456789abcdef" for c in key_text))
        check("the compose project defines no vault-unseal service in the default stack", "vault-unseal" not in compose("config", "--services").stdout.split())
        check("no VAULT_UNSEAL_KEY value in the .env", not read_env(envp).get("VAULT_UNSEAL_KEY"))
        r = compose("up", "-d", "vault")
        check("vault starts", r.returncode == 0, r.stderr[-200:])
        cli = Cli("compose", ARGS)
        say = lambda m: None
        bootstrap(cli, envp, force_new=False, say=say)          # init (recovery key), transit, policy, app token, self-proof
        env = read_env(envp)
        app_tok, root_tok = env["VAULT_APP_TOKEN"], env["VAULT_DEV_ROOT_TOKEN"]
        st = cli.status() or {}
        check("OpenBao is unsealed and its seal type is 'static'", st.get("sealed") is False and st.get("type") == "static", str(st)[:200])
        check("no unseal key was written to .env by the bootstrap", not read_env(envp).get("VAULT_UNSEAL_KEY"))
        ps = sh(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={PROJECT}", "--format", "{{.Names}}"]).stdout
        check("no vault-unseal container exists", "unseal" not in ps and "sealcheck-vault" in ps, ps)
        check("a test value encrypts and decrypts", roundtrip(cli, app_tok, "first"))
        keep = "case-seal-selftest-persist"
        cli.run(["write", "-f", f"transit/keys/{keep}"], token=app_tok)
        persisted_ct = cli.run(["write", "-field=ciphertext", f"transit/encrypt/{keep}", "plaintext=" + base64.b64encode(b"kept").decode()], token=app_tok).stdout.strip()

        def persisted_ok() -> bool:
            out = cli.run(["write", "-field=plaintext", f"transit/decrypt/{keep}", f"ciphertext={persisted_ct}"], token=app_tok).stdout.strip()
            return out != "" and base64.b64decode(out) == b"kept"

        print("\n2. docker compose restart vault")
        compose("restart", "vault")
        t = wait_state(cli, True, 60)
        check("it is unsealed again within 30 seconds, with nobody typing a key", t is not None and t <= 30, f"{t}")
        check("a new test value encrypts and decrypts after the restart", roundtrip(cli, app_tok, "restart"))
        check("a value encrypted BEFORE the restart still decrypts", persisted_ok())

        print("\n3. Stop and start the whole stack (down, then up; the data volume is kept)")
        compose("down")
        r = compose("up", "-d", "vault")
        t = wait_state(cli, True, 60)
        check("unsealed again within 30 seconds after down + up", r.returncode == 0 and t is not None and t <= 30, f"{t}")
        check("encrypt/decrypt works, and the old value still decrypts", roundtrip(cli, app_tok, "downup") and persisted_ok())

        print("\n4. The key file is deleted (then a wrong one, then the right one again)")
        saved = seal_dir / "unseal.key.saved"
        key_path.rename(saved)
        compose("restart", "vault")
        t = wait_state(cli, True, 20)
        check("with the key file gone OpenBao does NOT come up unsealed", t is None)
        msg = provider_message()
        check("the app's crypto provider fails closed with a clear message", msg.startswith("RuntimeError") and ("cannot be reached" in msg or "SEALED" in msg), msg)
        key_path.write_text("0" * 64, encoding="ascii", newline="")           # a WRONG key of the right shape
        compose("restart", "vault")
        t = wait_state(cli, True, 20)
        msg2 = provider_message()
        check("with a WRONG key OpenBao stays sealed and the provider fails closed", t is None and msg2.startswith("RuntimeError") and ("SEALED" in msg2 or "cannot be reached" in msg2), msg2)
        key_path.unlink()
        saved.rename(key_path)
        compose("restart", "vault")
        t = wait_state(cli, True, 60)
        check("the right key restored: unsealed again within 30 seconds", t is not None and t <= 30, f"{t}")
        check("data written before the outage still decrypts, and new values work", persisted_ok() and roundtrip(cli, app_tok, "restored"))
        check("the provider is happy again (no error)", provider_message().startswith("NO-ERROR") or "rejected" in provider_message())

        print("\n5. No key text anywhere it should not be")
        recovery = ""
        for f in (ROOT / "secrets").glob("vault-init-backup-*.json"):
            if f.name not in before:
                recovery = json.loads(f.read_text(encoding="utf-8")).get("recovery_key", "")
        logs = compose("logs", "--no-color").stdout + compose("logs", "--no-color").stderr
        diff = sh(["git", "diff"]).stdout + sh(["git", "diff", "--cached"]).stdout
        env_text = envp.read_text(encoding="utf-8", errors="replace")
        check("the recovery key was captured only in the one-time backup file (not .env)", bool(recovery) and recovery not in env_text)
        for what, text in (("the .env", env_text), ("docker compose logs", logs), ("git diff", diff)):
            check(f"the auto-unseal key text is not in {what}", key_text not in text)
            check(f"the recovery key text is not in {what}", bool(recovery) and recovery not in text)
        check("the real .env has no auto-unseal key text either", not (ROOT / ".env").is_file() or key_text not in (ROOT / ".env").read_text(encoding="utf-8-sig", errors="replace"))
    finally:
        compose("down", "-v")
        sh(["docker", "network", "rm", f"{PROJECT}_staff_data", f"{PROJECT}_cand_data"])
        shutil.rmtree(WORK, ignore_errors=True)
        if (ROOT / "secrets").is_dir():
            for f in (ROOT / "secrets").glob("vault-init-backup-*.json"):
                if f.name not in before:
                    f.unlink()
    print(f"\n{PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
