"""Set up the PERSISTENT Vault, once, and safely again whenever you like.

    .\\venv\\Scripts\\python.exe -m scripts.vault_bootstrap

What it does (each step is skipped when it is already done, so running it twice is harmless):
  1. waits for Vault to answer;
  2. on a brand-new Vault: initialises it. With the normal STATIC SEAL (auto-unseal, see vault/config/vault.hcl) init returns ONE
     RECOVERY key and a root token: the root token goes into .env (a copy of .env is kept first), the recovery key goes ONLY into a
     one-time backup file under secrets/ (mode 0600), never into .env. (Old Shamir-seal Vault: the unseal key goes to .env as before.)
  3. unseals Vault if it is sealed: with a static seal this never happens by hand (it unseals itself from secrets/seal/unseal.key;
     if it stays sealed the key file is missing or wrong: run `python -m scripts.gen_seal_key` for a NEW Vault only);
  4. turns on the transit (encryption) engine, writes the application policy (vault/app-policy.hcl) and creates the
     application's limited token (VAULT_APP_TOKEN: the app never sees the root token);
  5. PROVES it works: encrypts and decrypts a test value with the application token, then deletes the test key.

After it, a restart of Docker or of the laptop never wipes your cases: Vault keeps its data on a Docker volume and unseals itself.

The auto-unseal key is a FILE (secrets/seal/unseal.key), not a line in .env: whoever can read that file can open the Vault data, so
keep one copy in your password manager. Keep the root token and the recovery key there too; if the Docker volume "baodata" is deleted
(docker compose down -v), the cases cannot be recovered. A recovery key can NOT unseal Vault; it only authorises admin operations."""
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

    def __init__(self, mode: str, compose_args: list[str] | None = None):
        self.mode = mode
        self.compose_args = compose_args or []              # e.g. ["-p", "sealcheck", "-f", "x.yml"]: lets a test drive a separate compose project

    def run(self, args: list[str], token: str | None = None, stdin: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        if token:
            env["BAO_TOKEN"] = token                      # passed through the environment, never on a command line
        else:
            env.pop("BAO_TOKEN", None)
        if self.mode == "compose":
            cmd = ["docker", "compose", *self.compose_args, "exec", "-T"] + (["-e", "BAO_TOKEN"] if token else []) + ["vault", "bao"] + args
        else:
            cmd = ["bao"] + args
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
    raise BootstrapError("Vault is not answering. Start it first:  docker compose up -d vault   (it needs secrets/seal/unseal.key: python -m scripts.gen_seal_key)")


def is_static(st: dict | None) -> bool:
    """True when this OpenBao uses the static (auto-unseal) seal: init then gives RECOVERY keys, and nothing is ever unsealed by hand."""
    return bool(st) and st.get("type") == "static"


def initialise(cli: Cli, env_path: Path, force_new: bool, say, static: bool = False) -> tuple[str, str]:
    env = read_env(env_path)
    old_key, old_root = not blank(env.get("VAULT_UNSEAL_KEY")), not blank(env.get("VAULT_DEV_ROOT_TOKEN"))
    if (old_root if static else old_key) and not force_new:
        raise BootstrapError("this Vault has never been initialised, but .env already holds " + ("a root token" if static else "an unseal key") +
                             " from an earlier Vault. "
                             "Its data is gone (was the volume deleted?) and the old encrypted cases cannot be recovered. "
                             "If you are sure, run again with --force-new")
    shares = ["-recovery-shares=1", "-recovery-threshold=1"] if static else ["-key-shares=1", "-key-threshold=1"]
    r = cli.run(["operator", "init", *shares, "-format=json"])
    if r.returncode != 0:
        raise BootstrapError("bao operator init failed: " + (r.stderr.strip().splitlines() or ["(no message)"])[-1][:160])
    data = json.loads(r.stdout)
    key = (data.get("recovery_keys_b64" if static else "unseal_keys_b64") or [""])[0]
    root = data.get("root_token", "")
    if not key or not root:
        raise BootstrapError("bao operator init returned no key or token")
    backup_dir = ROOT / "secrets"
    backup_dir.mkdir(exist_ok=True)
    backup = backup_dir / f"vault-init-backup-{datetime.now():%Y%m%d-%H%M%S}.json"
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)          # private from the first byte
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps({("recovery_key" if static else "unseal_key"): key, "root_token": root,
                            "note": "ONE-TIME BACKUP. Put both in your password manager, then delete this file."}, indent=2))
    try:
        os.chmod(backup, 0o600)
    except OSError:
        pass
    if env_path.is_file():
        shutil.copyfile(env_path, env_path.with_name(env_path.name + f".before-vault-{datetime.now():%Y%m%d-%H%M%S}"))
    if static:
        set_env(env_path, {"VAULT_DEV_ROOT_TOKEN": root})                       # NO unseal key and NO recovery key in .env
        say(f"initialised a new Vault (auto-unseal). The root token was written to {env_path.name}; the RECOVERY key is only in the "
            f"one-time backup {backup.relative_to(ROOT)}")
    else:
        set_env(env_path, {"VAULT_UNSEAL_KEY": key, "VAULT_DEV_ROOT_TOKEN": root})
        say(f"initialised a new Vault. The unseal key and root token were written to {env_path.name}; a ONE-TIME backup is in {backup.relative_to(ROOT)}")
    say("  -> put both in your password manager NOW, then delete that backup file")
    return ("" if static else key), root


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
        key, root = initialise(cli, env_path, force_new, say, static=is_static(st))
        st = cli.status() or st
    else:
        say("Vault is already initialised")
    if st.get("sealed") and is_static(st):
        raise BootstrapError("Vault uses auto-unseal but is still sealed: its key file is missing or is not the key of this Vault's data. "
                             "Check secrets/seal/unseal.key (restore it from your password manager). A NEW key cannot open old data.")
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
