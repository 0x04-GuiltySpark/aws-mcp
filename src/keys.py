"""Secret settings read from the environment or from private files."""

import base64
import binascii
import os
import re
import stat
from pathlib import Path

SECRET_FILE_MAX_BYTES = 4096


class SettingError(ValueError):
    """An invalid setting. Messages name the setting and never include its value."""


def encode64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def decode64(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("Expected unpadded base64url text.")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error:
        raise ValueError("Expected unpadded base64url text.") from None


def open_directory(directory: Path) -> int:
    """Open an absolute directory without following a symlink in any component."""
    if not directory.is_absolute() or ".." in directory.parts:
        raise ValueError("Expected an absolute path without '..'.")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in directory.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def read_regular_file(directory_fd: int, name: str, max_bytes: int) -> bytes:
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected a regular file.")
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("File is too large.")
    return data


def read_secret(name: str, *, outside: Path | None = None) -> str:
    """Return NAME, or the contents of the file named by NAME_FILE."""
    value = os.environ.get(name, "").strip()
    raw_path = os.environ.get(f"{name}_FILE", "").strip()
    if value and raw_path:
        raise SettingError(f"Set either {name} or {name}_FILE, not both.")
    if raw_path:
        # pathlib keeps a leading '//', which would hide that the path is inside outside.
        path = Path(re.sub(r"^/+", "/", raw_path))
        if outside is not None and path.is_relative_to(outside):
            raise SettingError(f"{name}_FILE must be stored outside {outside}.")
        try:
            directory_fd = open_directory(path.parent)
            try:
                value = read_regular_file(directory_fd, path.name, SECRET_FILE_MAX_BYTES)
            finally:
                os.close(directory_fd)
            value = value.decode("utf-8").strip()
        except (OSError, ValueError):
            raise SettingError(
                f"{name}_FILE must be an absolute path to a readable regular file of at most "
                f"{SECRET_FILE_MAX_BYTES} bytes, without symlinks."
            ) from None
    if not value:
        raise SettingError(f"Set {name} or {name}_FILE.")
    return value


def read_key(name: str, redactor, *, outside: Path | None = None) -> bytes:
    """Read a 32-byte key encoded as hexadecimal and register it for redaction."""
    value = read_secret(name, outside=outside)
    redactor.register(value, value.lower(), value.upper())
    if not re.fullmatch(r"[0-9A-Fa-f]{64}", value):
        raise SettingError(f"{name} must be 64 hex digits; use `openssl rand -hex 32`.")
    return bytes.fromhex(value)
