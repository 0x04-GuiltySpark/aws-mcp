"""Private JSONL publication with process-safe capacity reservations."""

import errno
import fcntl
import os
import re
import stat
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from threading import RLock
from typing import BinaryIO

from src.configuration import (
    EXPORT_MAX_BYTES_CEILING,
    EXPORT_MAX_FILES_CEILING,
    EXPORT_RETENTION_CEILING,
    EXPORT_TOTAL_MAX_BYTES_CEILING,
    ServiceError,
    Settings,
)

EXPORT_NAME = re.compile(r"aws-[0-9a-f]{32}\.jsonl(?:\.partial)?\Z")


class ExportWriter:
    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self.stream = stream
        self.limit = limit

    def write(self, data: bytes) -> int:
        if self.tell() + len(data) > self.limit:
            raise ServiceError("EXPORT_LIMIT", "The export exceeds its reserved byte limit.")
        return self.stream.write(data)

    def tell(self) -> int:
        return self.stream.tell()


class Exports:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._lock = RLock()
        if not settings.export_dir.is_absolute():
            raise ValueError("Export directory must be absolute.")
        for value, ceiling in (
            (settings.export_max_bytes, EXPORT_MAX_BYTES_CEILING),
            (settings.export_total_max_bytes, EXPORT_TOTAL_MAX_BYTES_CEILING),
            (settings.export_max_files, EXPORT_MAX_FILES_CEILING),
            (settings.export_retention, EXPORT_RETENTION_CEILING),
        ):
            if not 1 <= value <= ceiling:
                raise ValueError("Export limits exceed the permitted range.")
        # Resolve every component with openat/O_NOFOLLOW, including parent directories.
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in settings.export_dir.parts[1:]:
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor
                )
                os.close(descriptor)
                descriptor = child
            self.directory_fd = descriptor
        except BaseException:
            os.close(descriptor)
            raise
        if not os.access(settings.export_dir, os.W_OK | os.X_OK):
            self.close()
            raise ValueError("Export directory must be writable by the sidecar UID/GID.")

    def close(self) -> None:
        os.close(self.directory_fd)

    @contextmanager
    def _directory_lock(self) -> Iterator[None]:
        # Separate instances/processes open independent directory descriptions.
        with self._lock:
            fcntl.flock(self.directory_fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(self.directory_fd, fcntl.LOCK_UN)

    def _names(self) -> list[str]:
        # Open a fresh directory description: overlay filesystems can retain an old
        # directory view on the descriptor held across export publication.
        scan_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=self.directory_fd)
        try:
            return os.listdir(scan_fd)
        finally:
            os.close(scan_fd)

    def _prune_expired(self) -> None:
        cutoff = time.time() - self.settings.export_retention
        for name in self._names():
            if not EXPORT_NAME.fullmatch(name):
                continue
            descriptor = None
            try:
                descriptor = os.open(
                    name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.directory_fd
                )
                info = os.fstat(descriptor)
                if not (
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == os.getuid()
                    and info.st_mtime < cutoff
                ):
                    continue
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                named = os.stat(name, dir_fd=self.directory_fd, follow_symlinks=False)
                if (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino):
                    os.unlink(name, dir_fd=self.directory_fd)
            except FileNotFoundError:
                pass
            except OSError as error:
                if error.errno != errno.ELOOP:
                    # O_NOFOLLOW refuses symlinks without touching their targets.
                    raise
            finally:
                if descriptor is not None:
                    os.close(descriptor)

    def prune_expired(self) -> None:
        with self._directory_lock():
            self._prune_expired()

    def cleanup(self) -> None:
        self.prune_expired()

    def _reserve(self, temporary: str, capacity: int) -> int:
        with self._directory_lock():
            self._prune_expired()
            inodes: dict[tuple[int, int], int] = {}
            for name in self._names():
                try:
                    info = os.stat(name, dir_fd=self.directory_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                inodes[(info.st_dev, info.st_ino)] = info.st_size
            if (
                len(inodes) >= self.settings.export_max_files
                or sum(inodes.values()) + capacity > self.settings.export_total_max_bytes
            ):
                raise ServiceError(
                    "EXPORT_QUOTA",
                    "Export storage is full; wait for retention or remove old exports.",
                    execution_started=False,
                )
            descriptor = os.open(
                temporary,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=self.directory_fd,
            )
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                # Logical size reserves capacity across processes and after a crash.
                os.ftruncate(descriptor, capacity)
            except BaseException:
                os.close(descriptor)
                os.unlink(temporary, dir_fd=self.directory_fd)
                raise
            return descriptor

    @contextmanager
    def write(self, max_bytes: int | None = None) -> Iterator[tuple[ExportWriter, str]]:
        capacity = self.settings.export_max_bytes if max_bytes is None else max_bytes
        if not 1 <= capacity <= self.settings.export_max_bytes:
            raise ServiceError("INVALID_LIMIT", "File output exceeds the configured export limit.")
        name = f"aws-{uuid.uuid4().hex}.jsonl"
        temporary = name + ".partial"
        descriptor = self._reserve(temporary, capacity)
        try:
            with os.fdopen(descriptor, "r+b") as stream:
                writer = ExportWriter(stream, capacity)
                yield writer, name
                stream.flush()
                stream.truncate(writer.tell())
                os.fsync(stream.fileno())
                with self._directory_lock():
                    info = os.fstat(stream.fileno())
                    named = os.stat(temporary, dir_fd=self.directory_fd, follow_symlinks=False)
                    if not stat.S_ISREG(named.st_mode) or (info.st_dev, info.st_ino) != (
                        named.st_dev,
                        named.st_ino,
                    ):
                        raise ServiceError(
                            "EXPORT_ERROR", "The export path changed during writing."
                        )
                    # No overwrite even if another process creates the final name.
                    os.link(
                        temporary,
                        name,
                        src_dir_fd=self.directory_fd,
                        dst_dir_fd=self.directory_fd,
                        follow_symlinks=False,
                    )
                    os.unlink(temporary, dir_fd=self.directory_fd)
                    os.fsync(self.directory_fd)
        except OSError as error:
            raise ServiceError(
                "EXPORT_ERROR",
                "Could not safely write the export; check disk space and permissions.",
                errno=error.errno,
            ) from None
        finally:
            with self._directory_lock():
                try:
                    os.unlink(temporary, dir_fd=self.directory_fd)
                except FileNotFoundError:
                    pass

    def metadata(self, name: str, size: int) -> dict[str, str | int]:
        if not EXPORT_NAME.fullmatch(name) or name.endswith(".partial"):
            raise ServiceError("EXPORT_ERROR", "Invalid generated export name.")
        return {
            "path": str(self.settings.client_export_dir / name),
            "bytes": size,
            "format": "jsonl",
        }
