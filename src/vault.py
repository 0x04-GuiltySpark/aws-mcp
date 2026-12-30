"""Encrypted credential storage used only by the admin service."""

import copy
import errno
import fcntl
import hashlib
import json
import os
import re
import sys
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.keys import decode64, encode64, open_directory, read_key, read_regular_file

DATA_DIRECTORY = Path("/data")
VAULT_NAME = "vault.enc"
VAULT_MAX_BYTES = 4 * 1024**2
FORMAT = "streaming-tech-mcp-vault"
VERSION = 1
CIPHER = "aes-256-gcm"
KEY_MODE = "direct"
NONCE_BYTES = 12
TEMPORARY_NAME = re.compile(r"vault\.enc\.[0-9a-f]{32}\.tmp")


class VaultError(Exception):
    """The vault cannot be read or written. Messages never include vault contents."""


class VaultConflict(VaultError):
    """The vault changed after the caller loaded it."""


@dataclass(frozen=True)
class Snapshot:
    payload: dict | None = field(repr=False)
    # Digest of the encrypted file; empty when no vault has been saved.
    digest: str
    encrypted: bytes = field(repr=False)


def _associated_data(service: str) -> bytes:
    return f"{service}:vault:v{VERSION}:{CIPHER}:{KEY_MODE}".encode()


def encrypt(payload: dict, key: bytes, service: str) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _associated_data(service))
    envelope = {
        "format": FORMAT,
        "version": VERSION,
        "service": service,
        "cipher": CIPHER,
        "key_mode": KEY_MODE,
        "nonce": encode64(nonce),
        "ciphertext": encode64(ciphertext),
    }
    return json.dumps(envelope, indent=2).encode() + b"\n"


def decrypt(encrypted: bytes, key: bytes, service: str) -> dict:
    try:
        envelope = json.loads(encrypted)
        nonce = decode64(envelope.pop("nonce"))
        ciphertext = decode64(envelope.pop("ciphertext"))
        expected = {
            "format": FORMAT,
            "version": VERSION,
            "service": service,
            "cipher": CIPHER,
            "key_mode": KEY_MODE,
        }
        if envelope != expected or type(envelope["version"]) is not int:
            raise ValueError
        if len(nonce) != NONCE_BYTES:
            raise ValueError
        payload = json.loads(AESGCM(key).decrypt(nonce, ciphertext, _associated_data(service)))
        if not isinstance(payload, dict):
            raise ValueError
        return payload
    except (InvalidTag, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise VaultError(
            f"{VAULT_NAME} cannot be decrypted; check the vault key and that the file belongs to this service."
        ) from None


class Vault:
    def __init__(self, service: str, key: bytes, directory: Path = DATA_DIRECTORY):
        self.service = service
        self.directory = directory
        self._key = key

    @contextmanager
    def _open(self, *, exclusive: bool = False) -> Iterator[int]:
        try:
            descriptor = open_directory(self.directory)
        except (OSError, ValueError):
            raise VaultError(
                f"{self.directory} must be a directory that UID {os.getuid()} can use, without symlinks."
            ) from None
        try:
            if exclusive:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                except OSError:
                    raise VaultError(
                        f"{self.directory} cannot be locked; use a local filesystem."
                    ) from None
            # Closing this descriptor also releases its lock.
            yield descriptor
        finally:
            os.close(descriptor)

    def _read(self, directory_fd: int, key: bytes) -> Snapshot:
        try:
            encrypted = read_regular_file(directory_fd, VAULT_NAME, VAULT_MAX_BYTES)
        except FileNotFoundError:
            return Snapshot(None, "", b"")
        except (OSError, ValueError):
            raise VaultError(
                f"{VAULT_NAME} must be a readable regular file of at most {VAULT_MAX_BYTES} bytes."
            ) from None
        return Snapshot(
            decrypt(encrypted, key, self.service),
            hashlib.sha256(encrypted).hexdigest(),
            encrypted,
        )

    def _write(self, directory_fd: int, payload: dict) -> Snapshot:
        encrypted = encrypt(payload, self._key, self.service)
        if len(encrypted) > VAULT_MAX_BYTES:
            raise VaultError(f"The vault would exceed its {VAULT_MAX_BYTES} byte limit.")
        temporary = f"{VAULT_NAME}.{uuid.uuid4().hex}.tmp"
        created = False
        try:
            for name in os.listdir(directory_fd):
                if TEMPORARY_NAME.fullmatch(name):
                    os.unlink(name, dir_fd=directory_fd)
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory_fd,
            )
            created = True
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, VAULT_NAME, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            created = False
            try:
                os.fsync(directory_fd)
            except OSError as error:
                # Some filesystems do not support syncing a directory.
                if error.errno not in (errno.EINVAL, errno.ENOTSUP):
                    raise
        except OSError:
            raise VaultError(
                f"{VAULT_NAME} could not be saved; check free space and directory ownership."
            ) from None
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except OSError:
                    pass
        return Snapshot(payload, hashlib.sha256(encrypted).hexdigest(), encrypted)

    def read(self) -> Snapshot:
        with self._open() as directory_fd:
            return self._read(directory_fd, self._key)

    def check_writable(self) -> None:
        with self._open() as directory_fd:
            if not os.access(".", os.W_OK | os.X_OK, dir_fd=directory_fd):
                raise VaultError(f"{self.directory} must be writable by the service's user.")

    def update(self, expected_digest: str, change: Callable[[dict | None], dict]) -> Snapshot:
        """Apply change to a copy of the payload if the vault still matches expected_digest."""
        with self._open(exclusive=True) as directory_fd:
            current = self._read(directory_fd, self._key)
            if current.digest != expected_digest:
                raise VaultConflict("The vault changed after this page was loaded.")
            payload = change(copy.deepcopy(current.payload))
            payload["revision"] = (current.payload or {}).get("revision", 0) + 1
            payload["updated_at"] = datetime.now(UTC).isoformat(timespec="seconds")
            return self._write(directory_fd, payload)

    def rekey(self, previous_key: bytes) -> None:
        with self._open(exclusive=True) as directory_fd:
            current = self._read(directory_fd, previous_key)
            if current.payload is None:
                raise VaultError(f"{self.directory} does not contain {VAULT_NAME}.")
            self._write(directory_fd, current.payload)


def main(arguments: list[str]) -> int:
    from src.configuration import ENV_PREFIX, SERVICE
    from src.security import Redactor

    if arguments != ["rekey"]:
        print("Usage: python -m src.vault rekey", file=sys.stderr)
        return 2
    redactor = Redactor()
    try:
        key = read_key(f"{ENV_PREFIX}_VAULT_KEY", redactor, outside=DATA_DIRECTORY)
        previous = read_key(f"{ENV_PREFIX}_VAULT_KEY_PREVIOUS", redactor, outside=DATA_DIRECTORY)
        Vault(SERVICE, key).rekey(previous)
    except (ValueError, VaultError) as error:
        print(f"Vault key was not changed: {error}", file=sys.stderr)
        return 1
    print("Vault re-encrypted with the new key.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
