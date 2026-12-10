"""Generated, private JSONL exports inside a directory held open without symlinks."""

import os
import re
import stat
import time
import uuid
from contextlib import contextmanager
from threading import RLock

from src.configuration import ServiceError, Settings

EXPORT_NAME = re.compile(r"aws-[0-9a-f]{32}\.jsonl(?:\.partial)?\Z")


class Exports:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._active = set()
        self._lock = RLock()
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
            raise ValueError("Export directory must be writable by the service UID/GID.")

    def close(self):
        os.close(self.directory_fd)

    def cleanup(self):
        cutoff = time.time() - self.settings.export_retention
        # Open a fresh directory description: overlay filesystems can retain an old
        # directory view on the descriptor held across export publication.
        scan_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=self.directory_fd)
        try:
            names = os.listdir(scan_fd)
        finally:
            os.close(scan_fd)
        for name in names:
            if not EXPORT_NAME.fullmatch(name):
                continue
            with self._lock:
                if name in self._active:
                    continue
            try:
                info = os.stat(name, dir_fd=self.directory_fd, follow_symlinks=False)
                if (
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == os.getuid()
                    and info.st_mtime < cutoff
                ):
                    os.unlink(name, dir_fd=self.directory_fd)
            except FileNotFoundError:
                pass

    @contextmanager
    def write(self):
        name = f"aws-{uuid.uuid4().hex}.jsonl"
        temporary = name + ".partial"
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=self.directory_fd,
        )
        with self._lock:
            self._active.add(temporary)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                yield stream, name
                stream.flush()
                os.fsync(stream.fileno())
                info = os.fstat(stream.fileno())
                named = os.stat(temporary, dir_fd=self.directory_fd, follow_symlinks=False)
                if not stat.S_ISREG(named.st_mode) or (info.st_dev, info.st_ino) != (
                    named.st_dev,
                    named.st_ino,
                ):
                    raise ServiceError("EXPORT_ERROR", "The export path changed during writing.")
            # No overwrite even if another client process creates the final name.
            os.link(
                temporary,
                name,
                src_dir_fd=self.directory_fd,
                dst_dir_fd=self.directory_fd,
                follow_symlinks=False,
            )
        except OSError as error:
            raise ServiceError(
                "EXPORT_ERROR",
                "Could not safely write the export; check disk space and shared-directory permissions.",
                errno=error.errno,
            ) from None
        finally:
            with self._lock:
                self._active.discard(temporary)
            try:
                os.unlink(temporary, dir_fd=self.directory_fd)
            except FileNotFoundError:
                pass

    def metadata(self, name: str, size: int):
        return {
            "path": str(self.settings.client_export_dir / name),
            "bytes": size,
            "format": "jsonl",
        }
