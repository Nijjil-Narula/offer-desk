"""Application secrets behind one interface (Vault KV today, Secret Manager later)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable, Optional

import hvac
from hvac import exceptions as hvac_exc

from .config import Settings


class SecretStore(ABC):
    @abstractmethod
    def get(self, name: str) -> Optional[str]: ...

    @abstractmethod
    def get_or_create(self, name: str, factory: Callable[[], str]) -> str: ...


class VaultSecretStore(SecretStore):
    MOUNT = "secret"

    def __init__(self, client: hvac.Client):
        self.client = client

    @classmethod
    def from_settings(cls, s: Settings) -> "VaultSecretStore":
        client = hvac.Client(url=s.vault_addr, token=s.vault_token, timeout=10)
        if not client.is_authenticated():
            raise RuntimeError("Vault rejected VAULT_APP_TOKEN")
        return cls(client)

    def get(self, name: str) -> Optional[str]:
        try:
            resp = self.client.secrets.kv.v2.read_secret_version(
                path=name, mount_point=self.MOUNT, raise_on_deleted_version=True
            )
        except hvac_exc.InvalidPath:
            return None
        return resp["data"]["data"]["value"]

    def get_or_create(self, name: str, factory: Callable[[], str]) -> str:
        existing = self.get(name)
        if existing is not None:
            return existing
        try:
            # cas=0 means "create only if it does not exist yet", so two racing callers
            # can never overwrite each other's value.
            self.client.secrets.kv.v2.create_or_update_secret(
                path=name, secret={"value": factory()}, cas=0, mount_point=self.MOUNT
            )
        except hvac_exc.InvalidRequest:
            pass  # someone else created it first - read theirs
        value = self.get(name)
        if value is None:
            raise RuntimeError(f"could not create secret {name!r}")
        return value
