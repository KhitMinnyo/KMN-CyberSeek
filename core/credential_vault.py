"""Authenticated encryption for credentials persisted by the orchestrator."""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


_PREFIX = "fernet:v1:"


class CredentialVaultError(RuntimeError):
    """Credential key or ciphertext could not be safely used."""


def _key_from_file(path: Path, *, create: bool) -> bytes:
    parent = path.parent
    try:
        try:
            parent.mkdir(mode=0o700, parents=True)
            created_parent = True
        except FileExistsError:
            created_parent = False
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent.is_symlink():
            raise CredentialVaultError("Credential key directory is unsafe")
        if os.name == "posix":
            if parent_info.st_uid != os.getuid():
                raise CredentialVaultError("Credential key directory owner is unsafe")
            if created_parent:
                os.chmod(parent, 0o700)
            elif stat.S_IMODE(parent_info.st_mode) & 0o077:
                raise CredentialVaultError("Credential key directory must be private")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            if not create:
                raise CredentialVaultError("Credential key is missing; restore the key before opening this database")
            key = Fernet.generate_key()
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(path, flags, 0o600)
            except FileExistsError:
                return _key_from_file(path, create=False)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(key + b"\n")
                    stream.flush()
                os.fsync(fd)
            finally:
                os.close(fd)
            return key
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_uid != os.getuid()):
                raise CredentialVaultError("Credential key file owner or type is unsafe")
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                key = stream.read(256).strip()
            Fernet(key)
            return key
        finally:
            os.close(fd)
    except CredentialVaultError:
        raise
    except (OSError, ValueError, TypeError):
        raise CredentialVaultError("Credential key file is unavailable or invalid") from None


class CredentialVault:
    """Encrypt persisted secrets and provide a keyed deduplication fingerprint.

    Set ``KMN_CREDENTIALS_KEY`` to use an externally managed Fernet key. When
    unset, a private key file is created under the user's config directory (or
    ``KMN_CREDENTIALS_KEY_FILE``). Back up the key separately from the database.
    """

    def __init__(self, key: bytes | str):
        try:
            raw = key.encode("ascii") if isinstance(key, str) else key
            self._fernet = Fernet(raw)
            self._fingerprint_key = hmac.digest(raw, b"KMN-CyberSeek credential fingerprint v1", "sha256")
        except (ValueError, TypeError, UnicodeError):
            raise CredentialVaultError("Invalid credential encryption key") from None

    @classmethod
    def from_environment(cls, *, encrypted_rows_exist=False):
        key = os.getenv("KMN_CREDENTIALS_KEY")
        if key:
            return cls(key)
        configured_path = os.getenv("KMN_CREDENTIALS_KEY_FILE")
        if configured_path:
            path = Path(configured_path).expanduser()
        else:
            config_home = Path(os.getenv("XDG_CONFIG_HOME", str(Path.home() / ".config"))).expanduser()
            path = config_home / "kmn-cyberseek" / "credentials.key"
        return cls(_key_from_file(path, create=not encrypted_rows_exist))

    @staticmethod
    def is_encrypted(value: str) -> bool:
        return isinstance(value, str) and value.startswith(_PREFIX)

    def encrypt(self, value: str) -> str:
        if not isinstance(value, str):
            raise CredentialVaultError("Credential secret must be text")
        if self.is_encrypted(value):
            self.decrypt(value)
            return value
        return _PREFIX + self._fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, value: str) -> str:
        if not self.is_encrypted(value):
            return value
        try:
            return self._fernet.decrypt(value[len(_PREFIX):].encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeError, ValueError):
            raise CredentialVaultError("Credential decryption failed; verify the configured key") from None

    def fingerprint(self, value: str) -> str:
        if not isinstance(value, str):
            raise CredentialVaultError("Credential secret must be text")
        return hmac.new(self._fingerprint_key, value.encode("utf-8"), hashlib.sha256).hexdigest()
