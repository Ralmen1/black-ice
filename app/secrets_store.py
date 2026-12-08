from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class SecretsStoreError(RuntimeError):
    """Raised when encrypted secrets cannot be decrypted (wrong master key or corrupted file)."""


class EncryptedSecretsStore:
    """Application-level encrypted key-value store for API keys and tokens, isolated from SQLite."""

    def __init__(self, secrets_file: Path, master_key: str = "") -> None:
        self.secrets_file = Path(secrets_file)
        self.secrets_file.parent.mkdir(parents=True, exist_ok=True)
        self._key_file = self.secrets_file.parent / ".secret.key"
        self._lock = threading.RLock()
        self._fernet = Fernet(self._resolve_fernet_key(master_key))
        self._cache: dict[str, str] = self._load_unlocked()

    def _resolve_fernet_key(self, master_key: str) -> bytes:
        mk = (master_key or "").strip()
        if mk:
            raw = mk.encode("utf-8")
            try:
                Fernet(raw)
                return raw
            except Exception:
                return base64.urlsafe_b64encode(hashlib.sha256(raw).digest())

        if self._key_file.exists():
            raw = self._key_file.read_bytes().strip()
            if raw:
                return raw

        generated = Fernet.generate_key()
        self._write_atomic(self._key_file, generated)
        self._restrict_permissions(self._key_file)
        return generated

    @staticmethod
    def _restrict_permissions(path: Path) -> None:
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _write_atomic(path: Path, data: bytes) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)

    def _load_unlocked(self) -> dict[str, str]:
        if not self.secrets_file.exists():
            return {}
        blob = self.secrets_file.read_bytes().strip()
        if not blob:
            return {}
        try:
            decrypted = self._fernet.decrypt(blob)
            parsed = json.loads(decrypted.decode("utf-8"))
        except (InvalidToken, ValueError) as exc:
            raise SecretsStoreError(
                f"Failed to decrypt '{self.secrets_file}': invalid BLACK_ICE_MASTER_KEY or corrupted file. "
                "Refusing to start or overwrite existing secrets."
            ) from exc
        if not isinstance(parsed, dict):
            raise SecretsStoreError(f"Corrupted secrets payload in '{self.secrets_file}'.")
        return {str(k): str(v) for k, v in parsed.items()}

    def _save_unlocked(self) -> None:
        payload = json.dumps(self._cache, ensure_ascii=False, sort_keys=True).encode("utf-8")
        token = self._fernet.encrypt(payload)
        self._write_atomic(self.secrets_file, token)
        self._restrict_permissions(self.secrets_file)

    def get(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            return self._cache.get(key, default)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._cache[key] = value
            self._save_unlocked()

    def delete(self, key: str) -> None:
        with self._lock:
            if key in self._cache:
                del self._cache[key]
                self._save_unlocked()

    def has(self, key: str) -> bool:
        with self._lock:
            return bool((self._cache.get(key) or "").strip())
