import json
import os
import stat
import threading

import pytest

from src import vault as vault_module
from src.configuration import ENV_PREFIX, SERVICE
from src.keys import SettingError, read_key
from src.security import Redactor
from src.vault import Vault, VaultConflict, VaultError, decrypt, encrypt
from tests.admin_fixture import VAULT_KEY

OTHER_KEY = bytes(32)
PAYLOAD = {"schema_version": 1, "note": "private-plaintext"}


@pytest.fixture
def directory(tmp_path):
    path = tmp_path / "data"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def vault(directory):
    return Vault(SERVICE, VAULT_KEY, directory)


def test_saved_vault_is_private_ciphertext(vault, directory):
    assert vault.read().payload is None
    saved = vault.update("", lambda current: dict(PAYLOAD))
    assert os.listdir(directory) == ["vault.enc"]
    path = directory / "vault.enc"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert b"private-plaintext" not in path.read_bytes()
    loaded = vault.read()
    assert loaded.digest == saved.digest
    assert loaded.payload["note"] == "private-plaintext" and loaded.payload["revision"] == 1
    assert "private-plaintext" not in repr(loaded)


def test_each_save_uses_a_new_nonce():
    nonces = {json.loads(encrypt(PAYLOAD, VAULT_KEY, SERVICE))["nonce"] for _ in range(20)}
    assert len(nonces) == 20


@pytest.mark.parametrize(
    "field,value",
    [
        ("format", "other"),
        ("version", 2),
        ("version", True),
        ("service", "other"),
        ("cipher", "none"),
        ("key_mode", "passphrase"),
        ("nonce", "AAAA"),
        ("ciphertext", "AAAA"),
        ("extra", "field"),
    ],
)
def test_altered_envelope_is_rejected(field, value):
    envelope = json.loads(encrypt(PAYLOAD, VAULT_KEY, SERVICE))
    envelope[field] = value
    with pytest.raises(VaultError, match="cannot be decrypted"):
        decrypt(json.dumps(envelope).encode(), VAULT_KEY, SERVICE)


def test_wrong_key_and_relabelled_service_are_rejected():
    encrypted = encrypt(PAYLOAD, VAULT_KEY, SERVICE)
    with pytest.raises(VaultError):
        decrypt(encrypted, OTHER_KEY, SERVICE)
    relabelled = json.loads(encrypted) | {"service": "other-mcp"}
    with pytest.raises(VaultError):
        decrypt(json.dumps(relabelled).encode(), VAULT_KEY, "other-mcp")


def test_symlinked_vault_or_directory_is_rejected(vault, directory, tmp_path):
    vault.update("", lambda current: dict(PAYLOAD))
    linked = tmp_path / "linked"
    linked.symlink_to(directory)
    with pytest.raises(VaultError, match="without symlinks"):
        Vault(SERVICE, VAULT_KEY, linked).read()
    moved = tmp_path / "moved.enc"
    (directory / "vault.enc").rename(moved)
    (directory / "vault.enc").symlink_to(moved)
    with pytest.raises(VaultError, match="regular file"):
        vault.read()


def test_stale_save_is_refused_even_after_a_restore(vault, directory):
    first = vault.update("", lambda current: dict(PAYLOAD))
    original = (directory / "vault.enc").read_bytes()
    second = vault.update(first.digest, lambda current: current | {"note": "second"})
    with pytest.raises(VaultConflict):
        vault.update(first.digest, lambda current: current)
    (directory / "vault.enc").write_bytes(original)
    restored = vault.update(first.digest, lambda current: current | {"note": "restored"})
    # Both files are revision 2, so only the digest can tell them apart.
    assert restored.payload["revision"] == second.payload["revision"]
    with pytest.raises(VaultConflict):
        vault.update(second.digest, lambda current: current)


def test_failed_save_keeps_the_previous_vault(vault, directory, monkeypatch):
    saved = vault.update("", lambda current: dict(PAYLOAD))

    def fail(*args, **kwargs):
        raise OSError("no space")

    monkeypatch.setattr(vault_module.os, "replace", fail)
    with pytest.raises(VaultError, match="could not be saved"):
        vault.update(saved.digest, lambda current: current)
    assert os.listdir(directory) == ["vault.enc"]
    assert vault.read().digest == saved.digest


def test_abandoned_temporary_file_is_removed_by_the_next_save(vault, directory):
    (directory / f"vault.enc.{'a' * 32}.tmp").write_bytes(b"partial")
    vault.update("", lambda current: dict(PAYLOAD))
    assert os.listdir(directory) == ["vault.enc"]


def test_concurrent_saves_cannot_both_succeed(vault):
    entered, release = threading.Event(), threading.Event()
    outcomes = []

    def slow(current):
        entered.set()
        assert release.wait(30)
        return dict(PAYLOAD)

    def save(change):
        try:
            vault.update("", change)
            outcomes.append("saved")
        except VaultConflict:
            outcomes.append("conflict")

    first = threading.Thread(target=save, args=(slow,))
    first.start()
    assert entered.wait(30)
    second = threading.Thread(target=save, args=(lambda current: dict(PAYLOAD),))
    second.start()
    release.set()
    first.join(30)
    second.join(30)
    assert sorted(outcomes) == ["conflict", "saved"]


def test_rekey_command_replaces_the_key(vault, directory, monkeypatch, capsys):
    vault.update("", lambda current: dict(PAYLOAD))
    monkeypatch.setattr(vault_module, "DATA_DIRECTORY", directory)
    monkeypatch.setattr(Vault.__init__, "__defaults__", (directory,))
    monkeypatch.setenv(f"{ENV_PREFIX}_VAULT_KEY", OTHER_KEY.hex())
    monkeypatch.setenv(f"{ENV_PREFIX}_VAULT_KEY_PREVIOUS", OTHER_KEY.hex())
    assert vault_module.main(["rekey"]) == 1
    assert vault.read().payload["note"] == "private-plaintext"
    monkeypatch.setenv(f"{ENV_PREFIX}_VAULT_KEY_PREVIOUS", VAULT_KEY.hex())
    assert vault_module.main(["rekey"]) == 0
    assert Vault(SERVICE, OTHER_KEY, directory).read().payload["note"] == "private-plaintext"
    with pytest.raises(VaultError):
        vault.read()
    output = capsys.readouterr()
    assert OTHER_KEY.hex() not in output.out + output.err


def test_key_is_redacted_in_either_case(monkeypatch):
    key = bytes([251, 255] * 16)
    monkeypatch.setenv("TEST_KEY", key.hex())
    redactor = Redactor()
    assert read_key("TEST_KEY", redactor) == key
    for form in (key.hex(), key.hex().upper()):
        assert form not in redactor.text(f"x {form} x")


@pytest.mark.parametrize("value", ["", "abc", "0" * 63, "0" * 66, "not a key at all"])
def test_invalid_key_is_rejected_without_its_value(monkeypatch, value):
    monkeypatch.setenv("TEST_KEY", value)
    with pytest.raises(SettingError, match="TEST_KEY") as error:
        read_key("TEST_KEY", Redactor())
    assert not value or value not in str(error.value)


def test_key_file_rules(monkeypatch, tmp_path):
    path = tmp_path / "key"
    path.write_text(VAULT_KEY.hex() + "\n")
    monkeypatch.setenv("TEST_KEY_FILE", str(path))
    assert read_key("TEST_KEY", Redactor()) == VAULT_KEY
    for spelling in (str(path), f"/{path}"):
        monkeypatch.setenv("TEST_KEY_FILE", spelling)
        with pytest.raises(SettingError, match="outside"):
            read_key("TEST_KEY", Redactor(), outside=tmp_path)
    monkeypatch.setenv("TEST_KEY", VAULT_KEY.hex())
    with pytest.raises(SettingError, match="not both"):
        read_key("TEST_KEY", Redactor())
    monkeypatch.delenv("TEST_KEY")
    link = tmp_path / "link"
    link.symlink_to(path)
    monkeypatch.setenv("TEST_KEY_FILE", str(link))
    with pytest.raises(SettingError, match="without symlinks"):
        read_key("TEST_KEY", Redactor())
