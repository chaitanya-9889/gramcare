"""Pluggable KeyProvider and global LOCKED/UNLOCKED node state manager for gramcare.

Security invariant: Never write SQLCIPHER_KEY to .env and never log, print, or include
plaintext database keys or passphrases in exceptions or repr strings.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
from abc import ABC, abstractmethod
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KDF_NAME = "PBKDF2-HMAC-SHA256"
KDF_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
HEX_KEY_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class KeyProvider(ABC):
    """Abstract interface for supplying the SQLCipher database key in volatile RAM."""

    @abstractmethod
    def is_initialized(self) -> bool:
        """Return True if key material has been provisioned for this node."""

    @abstractmethod
    def is_unlocked(self) -> bool:
        """Return True if the database key is currently loaded in volatile RAM."""

    @abstractmethod
    def initialize(self, passphrase: str) -> None:
        """Generate, wrap, persist, and load a new database key into RAM."""

    @abstractmethod
    def unlock(self, passphrase: str) -> None:
        """Unwrap persisted key material into volatile RAM."""

    @abstractmethod
    def lock(self) -> None:
        """Evict the database key from volatile RAM."""

    @abstractmethod
    def get_db_key(self) -> str:
        """Return the 64-char hex SQLCipher key from RAM, or raise if LOCKED."""


class PassphraseKeyProvider(KeyProvider):
    """Passphrase-wrapped SQLCipher key stored in <DATA_DIR>/keyfile.enc."""

    def __init__(self, data_dir: Path | str | None = None) -> None:
        self._explicit_data_dir = Path(data_dir) if data_dir is not None else None
        self._key: str | None = None
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        state = "UNLOCKED" if self._key is not None else "LOCKED"
        return f"PassphraseKeyProvider(data_dir={self.data_dir!s}, state={state})"

    @property
    def data_dir(self) -> Path:
        if self._explicit_data_dir is not None:
            return self._explicit_data_dir
        return Path(os.getenv("DATA_DIR", "/data"))

    @property
    def keyfile_path(self) -> Path:
        return self.data_dir / "keyfile.enc"

    @staticmethod
    def _derive_kek(passphrase: str, salt: bytes, iterations: int) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_BYTES,
            salt=salt,
            iterations=iterations,
        )
        return kdf.derive(passphrase.encode("utf-8"))

    @staticmethod
    def _restrict_permissions(path: Path) -> None:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def is_initialized(self) -> bool:
        return self.keyfile_path.exists()

    def is_unlocked(self) -> bool:
        with self._lock:
            return self._key is not None

    def initialize(self, passphrase: str) -> None:
        if not isinstance(passphrase, str) or len(passphrase) < 8:
            raise ValueError("Passphrase must be at least 8 characters long")

        with self._lock:
            if self.is_initialized():
                raise FileExistsError("Node keyfile is already initialized")

            target_dir = self.data_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            keyfile = self.keyfile_path

            db_key = secrets.token_hex(32)
            salt = os.urandom(SALT_BYTES)
            nonce = os.urandom(NONCE_BYTES)
            kek = self._derive_kek(passphrase, salt, KDF_ITERATIONS)
            ciphertext = AESGCM(kek).encrypt(nonce, db_key.encode("utf-8"), None)

            payload = {
                "kdf": KDF_NAME,
                "iterations": KDF_ITERATIONS,
                "salt": base64.b64encode(salt).decode("ascii"),
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            }

            tmp_path = target_dir / f".keyfile.{secrets.token_hex(8)}.tmp"
            tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            self._restrict_permissions(tmp_path)
            os.replace(tmp_path, keyfile)
            self._restrict_permissions(keyfile)
            self._key = db_key

    def unlock(self, passphrase: str) -> None:
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("Invalid passphrase")

        with self._lock:
            if not self.is_initialized():
                raise FileNotFoundError("Node keyfile is not initialized")

            try:
                data = json.loads(self.keyfile_path.read_text(encoding="utf-8"))
                kdf_name = data["kdf"]
                iterations = int(data["iterations"])
                if kdf_name != KDF_NAME or iterations < MIN_ITERATIONS:
                    raise ValueError("Unsupported keyfile KDF parameters")
                salt = base64.b64decode(data["salt"])
                nonce = base64.b64decode(data["nonce"])
                ciphertext = base64.b64decode(data["ciphertext"])
                kek = self._derive_kek(passphrase, salt, iterations)
                plaintext = AESGCM(kek).decrypt(nonce, ciphertext, None)
                db_key = plaintext.decode("utf-8")
                if not HEX_KEY_PATTERN.fullmatch(db_key):
                    raise ValueError("Invalid unwrapped key format")
            except (InvalidTag, ValueError, KeyError, TypeError):
                raise ValueError("Invalid passphrase") from None

            self._key = db_key

    def lock(self) -> None:
        with self._lock:
            self._key = None

    def get_db_key(self) -> str:
        with self._lock:
            if self._key is None:
                raise RuntimeError("Node is LOCKED")
            return self._key


class TPMKeyProvider(KeyProvider):
    """Production TPM 2.0 sealing interface placeholder for Linux edge appliances."""

    _MESSAGE = "TPM 2.0 sealing is configured for Linux edge appliances only"

    def is_initialized(self) -> bool:
        raise NotImplementedError(self._MESSAGE)

    def is_unlocked(self) -> bool:
        raise NotImplementedError(self._MESSAGE)

    def initialize(self, passphrase: str) -> None:
        raise NotImplementedError(self._MESSAGE)

    def unlock(self, passphrase: str) -> None:
        raise NotImplementedError(self._MESSAGE)

    def lock(self) -> None:
        raise NotImplementedError(self._MESSAGE)

    def get_db_key(self) -> str:
        raise NotImplementedError(self._MESSAGE)


class NodeStateManager:
    """Global node security state machine: LOCKED <-> UNLOCKED."""

    def __init__(self, provider: KeyProvider) -> None:
        self._provider = provider
        self._lock = threading.RLock()
        self._state = "LOCKED"

    @property
    def provider(self) -> KeyProvider:
        with self._lock:
            return self._provider

    @property
    def data_dir(self) -> Path:
        with self._lock:
            explicit = getattr(self._provider, "data_dir", None)
            if isinstance(explicit, Path):
                return explicit
            return Path(os.getenv("DATA_DIR", "/data"))

    @property
    def state(self) -> str:
        with self._lock:
            if self._state == "UNLOCKED" and self._provider.is_unlocked():
                return "UNLOCKED"
            self._state = "LOCKED"
            return "LOCKED"

    def set_provider(self, provider: KeyProvider) -> None:
        with self._lock:
            self._provider = provider
            self._state = "UNLOCKED" if provider.is_unlocked() else "LOCKED"

    def is_initialized(self) -> bool:
        with self._lock:
            return self._provider.is_initialized()

    def is_unlocked(self) -> bool:
        return self.state == "UNLOCKED"

    def initialize(self, passphrase: str) -> None:
        with self._lock:
            self._provider.initialize(passphrase)
            self._state = "UNLOCKED"

    def unlock(self, passphrase: str) -> None:
        with self._lock:
            self._provider.unlock(passphrase)
            self._state = "UNLOCKED"

    def lock(self) -> None:
        with self._lock:
            self._provider.lock()
            self._state = "LOCKED"

    def get_db_key(self) -> str:
        with self._lock:
            if self._state != "UNLOCKED" or not self._provider.is_unlocked():
                self._state = "LOCKED"
                raise RuntimeError("Node is LOCKED")
            return self._provider.get_db_key()


node_state = NodeStateManager(PassphraseKeyProvider())
