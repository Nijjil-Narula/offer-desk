"""Set up the PERSISTENT Vault, once, and safely again whenever you like.

    .\\venv\\Scripts\\python.exe -m scripts.vault_bootstrap

What it does (each step is skipped when it is already done, so running it twice is harmless):
  1. waits for Vault to answer;
  2. on a brand-new Vault: initialises it with ONE unseal key and writes the key and the root token into .env
     (a copy of .env is kept first, and a one-time backup file is written under secrets/);
  3. unseals Vault if it is sealed;
  4. turns on the transit (encryption) engine, writes the application policy (vault/app-policy.hcl) and creates the
     application's limited token (VAULT_APP_TOKEN: the app never sees the root token);
  5. PROVES it works: encrypts and decrypts a test value with the application token, then deletes the test key.

After it, a restart of Docker or of the laptop never wipes your cases: Vault keeps its data on a Docker volume, and the
vault-unseal helper unseals it by itself within seconds.

DEMO TRADE-OFF: the unseal key is kept in .env next to the other secrets. Anyone who can read the project folder can unseal
Vault. Production uses Google Cloud KMS auto-unseal and no key sits in a file. Keep the key and the root token in your
password manager too; if the Docker volume "vaultdata" is deleted (docker compose down -v), the cases cannot be recovered."""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_NAME = "offerdesk-app"
PLACEHOLDERS = ("replace", "change", "your-", "xxx")      # NOT "": every string starts with an empty string


class BootstrapError(Exception):
    """Safe to print: never contains a key or token."""


# ----------------------------------------------------------------------------------------------------------- the vault CLI
class Cli:
    """Runs the `vault` command: inside the compose container (default) or directly on this machine (testing)."""

    def __init__(self, mode: str):
        self.mode = mode

    def run(self, args: list[str], token: str | None = None, stdin: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        if token:
            env["VAULT_TOKEN"] = token                      # passed through the environment, never on a command line
        else:
            env.pop("VAULT_TOKEN", None)
        if self.mode == "compose":
            cmd = ["docker", "compose", "exec", "-T"] + (["-e", "VAULT_TOKEN"] if token else []) + ["vault", "vault"] + args
        else:
            cmd = ["vault"] + args
        try:
            return subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=env, timeout=timeout, cwd=str(ROOT))
        except FileNotFoundError:
            raise BootstrapError("could not run " + ("docker" if self.mode == "compose" else "vault") + ": is it installed and on the PATH?") from None
        except subprocess.TimeoutExpired:
            raise BootstrapError("Vault did not answer in time") from None

    def status(self) -> dict | None:
        r = self.run(["status", "-format=json"])
        if r.returncode in (0, 2) and r.stdout.strip().startswith("{"):            # 2 = sealed or not initialised
            return json.loads(r.stdout)
        return None


# ----------------------------------------------------------------------------------------------------------- .env handling
def read_env(path: Path) -> dict:
    out = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def set_env(path: Path, values: dict) -> None:
    """Replace or append KEY=value lines, keeping everything else (comments, order, line endings) exactly as it was."""
    raw = path.read_bytes() if path.is_file() else b""
    bom = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
    text = raw[len(bom):].decode("utf-8", errors="replace")
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(nl) if text else []
    for key, val in values.items():
        done = False
        for i, line in enumerate(lines):
            if line.strip().startswith(f"{key}=") and not line.lstrip().startswith("#"):
                lines[i] = f"{key}={val}"
                done = True
        if not done:
            if lines and lines[-1].strip() != "":
                lines.append("")
            lines.append(f"{key}={val}")
    out = nl.join(lines)
    if not out.endswith(nl):
        out += nl
    path.write_bytes(bom + out.encode("utf-8"))


def blank(v: str | None) -> bool:
    v = (v or "").strip().lower()
    return v == "" or v.startswith(PLACEHOLDERS)


# ----------------------------------------------------------------------------------------------------------- the steps
def wait_for_vault(cli: Cli, seconds: int = 90) -> dict:
    end = time.time() + seconds
    while time.time() < end:
        st = cli.status()
        if st is not None:
            return st
        time.sleep(2)
    raise BootstrapError("Vault is not answering. Start it first:  docker compose up -d vault vault-unseal")


def initialise(cli: Cli, env_path: Path, force_new: bool, say) -> tuple[str, str]:
    env = read_env(env_path)
    if not blank(env.get("VAULT_UNSEAL_KEY")) and not force_new:
        raise BootstrapError("this Vault has never been initialised, but .env already holds an unseal key from an earlier Vault. "
                             "Its data is gone (was the volume deleted?) and the old encrypted cases cannot be recovered. "
                             "If you are sure, run again with --force-new")
    r = cli.run(["operator", "init", "-key-shares=1", "-key-threshold=1", "-format=json"])
    if r.returncode != 0:
        raise BootstrapError("vault operator init failed: " + (r.stderr.strip().splitlines() or ["(no message)"])[-1][:160])
    data = json.loads(r.stdout)
    key = (data.get("unseal_keys_b64") or [""])[0]
    root = data.get("root_token", "")
    if not key or not root:
        raise BootstrapError("vault operator init returned no key or token")
    backup_dir = ROOT / "secrets"
    backup_dir.mkdir(exist_ok=True)
    backup = backup_dir / f"vault-init-backup-{datetime.now():%Y%m%d-%H%M%S}.json"
    backup.write_text(json.dumps({"unseal_key": key, "root_token": root, "note": "ONE-TIME BACKUP. Put both in your password manager, then delete this file."}, indent=2), encoding="utf-8")
    try:
        os.chmod(backup, 0o600)
    except OSError:
        pass
    if env_path.is_file():
        shutil.copyfile(env_path, env_path.with_name(env_path.name + f".before-vault-{datetime.now():%Y%m%d-%H%M%S}"))
    set_env(env_path, {"VAULT_UNSEAL_KEY": key, "VAULT_DEV_ROOT_TOKEN": root})
    say(f"initialised a new Vault. The unseal key and root token were written to {env_path.name}; a ONE-TIME backup is in {backup.relative_to(ROOT)}")
    say("  -> put both in your password manager NOW, then delete that backup file")
    return key, root


def unseal(cli: Cli, key: str) -> None:
    # `vault operator unseal` only accepts the key as an argument or at a terminal prompt. The API call below takes it as JSON on
    # stdin instead, so the key never appears on any command line.
    r = cli.run(["write", "-format=json", "sys/unseal", "-"], stdin=json.dumps({"key": key}))
    st = cli.status()
    if r.returncode != 0 or st is None or st.get("sealed"):
        raise BootstrapError("Vault rejected the unseal key: is VAULT_UNSEAL_KEY in .env the key for THIS Vault volume?")


def configure(cli: Cli, root: str, app_token: str, policy_file: Path, say) -> None:
    r = cli.run(["token", "lookup"], token=root)
    if r.returncode != 0:
        raise BootstrapError("the root token in .env (VAULT_DEV_ROOT_TOKEN) is not accepted by this Vault")
    r = cli.run(["secrets", "list", "-format=json"], token=root)
    if '"transit/"' not in r.stdout:
        r = cli.run(["secrets", "enable", "transit"], token=root)
        if r.returncode != 0:
            raise BootstrapError("could not enable the transit engine")
        say("enabled the transit (encryption) engine")
    else:
        say("transit engine already enabled")
    # The application also keeps small secrets (for example the email-code pepper) under secret/ as KV version 2. Vault's DEV mode
    # mounted it automatically; a real (persistent) Vault does NOT, and without it the portal fails with 'no handler for route'.
    mounts = {}
    try:
        mounts = json.loads(cli.run(["secrets", "list", "-format=json"], token=root).stdout or "{}")
    except ValueError:
        pass
    kv = mounts.get("secret/")
    if kv is None:
        r = cli.run(["secrets", "enable", "-path=secret", "-version=2", "kv"], token=root)
        if r.returncode != 0:
            raise BootstrapError("could not enable the secret/ (KV version 2) engine")
        say("enabled the secret/ engine (KV version 2) for the application's small secrets")
    elif kv.get("type") != "kv" or str((kv.get("options") or {}).get("version", "")) != "2":
        raise BootstrapError("secret/ exists but is not a KV version 2 engine; the application needs version 2")
    else:
        say("secret/ engine (KV version 2) already enabled")
    if not policy_file.is_file():
        raise BootstrapError(f"{policy_file} not found")
    r = cli.run(["policy", "write", POLICY_NAME, "-"], token=root, stdin=policy_file.read_text(encoding="utf-8"))
    if r.returncode != 0:
        raise BootstrapError("could not write the application policy")
    say(f"application policy '{POLICY_NAME}' written (from {policy_file.name})")
    if cli.run(["token", "lookup"], token=app_token).returncode != 0:
        r = cli.run(["token", "create", f"-id={app_token}", f"-policy={POLICY_NAME}", "-no-default-policy", "-orphan", "-period=768h",
                     "-display-name=offerdesk-app"], token=root)
        if r.returncode != 0:
            raise BootstrapError("could not create the application token")
        say("created the application's limited token (VAULT_APP_TOKEN)")
    else:
        say("application token already exists")


def prove(cli: Cli, app_token: str, say) -> None:
    key = f"case-bootstrap-selftest-{secrets.token_hex(4)}"
    secret = "round-trip-" + secrets.token_hex(6)
    b64 = base64.b64encode(secret.encode()).decode()
    cleanup = lambda: (cli.run(["write", f"transit/keys/{key}/config", "deletion_allowed=true"], token=app_token),
                       cli.run(["delete", f"transit/keys/{key}"], token=app_token))
    try:
        if cli.run(["write", "-f", f"transit/keys/{key}"], token=app_token).returncode != 0:
            raise BootstrapError("the application token cannot create an encryption key: policy problem")
        r = cli.run(["write", "-field=ciphertext", f"transit/encrypt/{key}", f"plaintext={b64}"], token=app_token)
        ct = r.stdout.strip()
        if r.returncode != 0 or not ct.startswith("vault:v1:"):
            raise BootstrapError("encryption with the application token failed")
        r = cli.run(["write", "-field=plaintext", f"transit/decrypt/{key}", f"ciphertext={ct}"], token=app_token)
        if r.returncode != 0 or base64.b64decode(r.stdout.strip() or "").decode() != secret:
            raise BootstrapError("decryption did not return the original value")
    finally:
        cleanup()
    # small-secret store: write and read back a value with the application token (the same calls the portal makes)
    value = "kv-round-trip-" + secrets.token_hex(6)
    r = cli.run(["write", "secret/data/offerdesk/bootstrap-selftest", "-"], token=app_token, stdin=json.dumps({"data": {"value": value}}))
    if r.returncode != 0:
        raise BootstrapError("the application token cannot write a small secret under secret/offerdesk/: policy or mount problem")
    r = cli.run(["read", "-format=json", "secret/data/offerdesk/bootstrap-selftest"], token=app_token)
    try:
        back = json.loads(r.stdout)["data"]["data"]["value"]
    except (ValueError, KeyError, TypeError):
        back = None
    if back != value:
        raise BootstrapError("the application token could not read back a small secret")
    say("PROVED: the application token encrypted and decrypted a test value (the test key was deleted) and stored and read back a small secret")


def bootstrap(cli: Cli, env_path: Path, force_new: bool = False, say=print, policy_file: Path | None = None) -> None:
    policy_file = policy_file or (ROOT / "vault" / "app-policy.hcl")
    st = wait_for_vault(cli)
    env = read_env(env_path)
    key, root = env.get("VAULT_UNSEAL_KEY", ""), env.get("VAULT_DEV_ROOT_TOKEN", "")
    if not st.get("initialized"):
        key, root = initialise(cli, env_path, force_new, say)
        st = cli.status() or st
    else:
        say("Vault is already initialised")
    if st.get("sealed"):
        if blank(key):
            raise BootstrapError("Vault is sealed and VAULT_UNSEAL_KEY is not in .env. Put the key from your password manager there")
        unseal(cli, key)
        say("unsealed Vault")
    else:
        say("Vault is unsealed")
    if blank(root):
        raise BootstrapError("VAULT_DEV_ROOT_TOKEN (the root token) is not in .env. Put it there from your password manager")
    app_token = read_env(env_path).get("VAULT_APP_TOKEN", "")
    if blank(app_token):
        app_token = "offerdesk-" + secrets.token_urlsafe(32)
        set_env(env_path, {"VAULT_APP_TOKEN": app_token})
        say("generated VAULT_APP_TOKEN and wrote it to .env")
    configure(cli, root, app_token, policy_file, say)
    prove(cli, app_token, say)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env-file", default=str(ROOT / ".env"))
    ap.add_argument("--runner", choices=("compose", "direct"), default="compose",
                    help="compose (default): run vault inside its container. direct: run the vault command on this machine (testing)")
    ap.add_argument("--force-new", action="store_true", help="initialise a new Vault even though .env holds a key from an old one")
    args = ap.parse_args()
    try:
        bootstrap(Cli(args.runner), Path(args.env_file), args.force_new, say=lambda m: print("  " + m))
    except BootstrapError as exc:
        print(f"\nStopped: {exc}")
        return 1
    print("\nDone. Next:  docker compose up -d   (then it survives every restart)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
