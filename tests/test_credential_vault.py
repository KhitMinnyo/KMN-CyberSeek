import os
import stat

import pytest
from cryptography.fernet import Fernet

from core.credential_vault import CredentialVault, CredentialVaultError


def test_vault_roundtrip_and_stable_keyed_fingerprint():
    vault = CredentialVault(Fernet.generate_key())
    encrypted = vault.encrypt("lab-secret")
    assert encrypted != "lab-secret"
    assert vault.decrypt(encrypted) == "lab-secret"
    assert vault.fingerprint("lab-secret") == vault.fingerprint("lab-secret")
    assert vault.fingerprint("lab-secret") != vault.fingerprint("other-secret")


def test_private_key_file_is_created_with_restrictive_permissions(tmp_path, monkeypatch):
    key_file = tmp_path / "private" / "credentials.key"
    monkeypatch.delenv("KMN_CREDENTIALS_KEY", raising=False)
    monkeypatch.setenv("KMN_CREDENTIALS_KEY_FILE", str(key_file))
    vault = CredentialVault.from_environment()
    assert vault.decrypt(vault.encrypt("secret")) == "secret"
    if os.name == "posix":
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(key_file.parent.stat().st_mode) == 0o700


def test_encrypted_data_never_replaces_a_missing_key(tmp_path, monkeypatch):
    monkeypatch.delenv("KMN_CREDENTIALS_KEY", raising=False)
    monkeypatch.setenv("KMN_CREDENTIALS_KEY_FILE", str(tmp_path / "missing" / "key"))
    with pytest.raises(CredentialVaultError, match="key is missing"):
        CredentialVault.from_environment(encrypted_rows_exist=True)


def test_custom_key_directory_must_not_be_shared(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    monkeypatch.delenv("KMN_CREDENTIALS_KEY", raising=False)
    monkeypatch.setenv("KMN_CREDENTIALS_KEY_FILE", str(shared / "key"))
    with pytest.raises(CredentialVaultError, match="must be private"):
        CredentialVault.from_environment()
