"""Encryption behind one interface.

Today: Vault transit (free, self-hosted). Later: Cloud KMS. Only the class behind
EncryptionProvider changes - nothing that calls encrypt/decrypt does.

Every case gets its OWN keys, and the key never leaves Vault. Destroying a key is
the crypto-erase: the ciphertext left in Postgres becomes permanently unreadable."""
from __future__ import annotations

import base64
import json
from abc import ABC, abstractmethod

import hvac
from hvac import exceptions as hvac_exc

from .config import Settings


class DecryptionError(Exception):
    """Ciphertext cannot be decrypted (key destroyed, wrong key, or corrupted data)."""


class EncryptionProvider(ABC):
    @abstractmethod
    def create_key(self, key_id: str) -> None: ...

    @abstractmethod
    def encrypt(self, key_id: str, plaintext: bytes) -> str: ...

    @abstractmethod
    def decrypt(self, key_id: str, ciphertext: str) -> bytes: ...

    @abstractmethod
    def destroy_key(self, key_id: str) -> bool:
        """Irreversibly delete the key. Returns False if it was already gone."""

    @abstractmethod
    def key_exists(self, key_id: str) -> bool: ...

    def encrypt_json(self, key_id: str, obj) -> str:
        data = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return self.encrypt(key_id, data)

    def decrypt_json(self, key_id: str, ciphertext: str):
        return json.loads(self.decrypt(key_id, ciphertext).decode("utf-8"))


class VaultTransitProvider(EncryptionProvider):
    MOUNT = "transit"

    def __init__(self, client: hvac.Client):
        self.client = client

    @classmethod
    def from_settings(cls, s: Settings) -> "VaultTransitProvider":
        client = hvac.Client(url=s.vault_addr, token=s.vault_token, timeout=10)
        try:
            sealed = client.sys.is_sealed()
        except Exception as exc:                     # not reachable at all
            raise RuntimeError("Vault cannot be reached - encryption is unavailable, so nothing is read or written") from exc
        if sealed:
            raise RuntimeError("Vault is SEALED - it could not unseal itself (is the auto-unseal key file in place?). Nothing is read or written until it is unsealed")
        if not client.is_authenticated():
            raise RuntimeError("Vault rejected VAULT_APP_TOKEN - was vault-init re-run after the last restart?")
        return cls(client)

    @property
    def _transit(self):
        return self.client.secrets.transit

    def create_key(self, key_id: str) -> None:
        self._transit.create_key(
            name=key_id,
            key_type="aes256-gcm96",
            exportable=False,             # key material can never be read back out
            allow_plaintext_backup=False,
            mount_point=self.MOUNT,
        )

    def encrypt(self, key_id: str, plaintext: bytes) -> str:
        resp = self._transit.encrypt_data(
            name=key_id,
            plaintext=base64.b64encode(plaintext).decode("ascii"),
            mount_point=self.MOUNT,
        )
        return resp["data"]["ciphertext"]

    def decrypt(self, key_id: str, ciphertext: str) -> bytes:
        try:
            resp = self._transit.decrypt_data(name=key_id, ciphertext=ciphertext, mount_point=self.MOUNT)
        except (hvac_exc.InvalidRequest, hvac_exc.InvalidPath) as exc:
            raise DecryptionError(f"cannot decrypt with key {key_id!r}") from exc
        return base64.b64decode(resp["data"]["plaintext"])

    def key_exists(self, key_id: str) -> bool:
        try:
            self._transit.read_key(name=key_id, mount_point=self.MOUNT)
            return True
        except hvac_exc.InvalidPath:
            return False

    def destroy_key(self, key_id: str) -> bool:
        if not self.key_exists(key_id):
            return False
        self._transit.update_key_configuration(name=key_id, deletion_allowed=True, mount_point=self.MOUNT)
        self._transit.delete_key(name=key_id, mount_point=self.MOUNT)
        return True
