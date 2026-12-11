"""Export limits hold across concurrent writers and restart reservations."""

import asyncio
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue
from threading import Event

import pytest

from server import create_mcp
from src.configuration import ServiceError, Settings
from src.exports import Exports


def test_concurrent_instances_reserve_before_file_creation(tmp_path):
    settings = Settings(export_dir=tmp_path, export_max_bytes=16, export_total_max_bytes=32)
    outcomes = Queue()
    release = Event()

    def export():
        exports = Exports(settings)
        try:
            try:
                with exports.write() as (stream, _):
                    stream.write(b"data")
                    outcomes.put("reserved")
                    assert release.wait(5)
            except ServiceError as error:
                outcomes.put(error.code)
        finally:
            exports.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(export) for _ in range(4)]
        try:
            assert sorted(outcomes.get(timeout=5) for _ in futures) == [
                "EXPORT_QUOTA",
                "EXPORT_QUOTA",
                "reserved",
                "reserved",
            ]
            assert len(list(tmp_path.iterdir())) == 2
            assert sum(p.stat().st_size for p in tmp_path.iterdir()) == 32
        finally:
            release.set()
        for future in futures:
            future.result()
    assert sum(p.stat().st_size for p in tmp_path.iterdir()) == 8
    assert all(not p.name.endswith(".partial") for p in tmp_path.iterdir())


def test_restart_partial_counts_until_expiry_and_hardlinks_count_once(tmp_path):
    settings = Settings(
        export_dir=tmp_path,
        export_max_bytes=16,
        export_total_max_bytes=32,
        export_max_files=2,
    )
    abandoned = tmp_path / ("aws-" + "a" * 32 + ".jsonl.partial")
    abandoned.write_bytes(b"x" * 16)
    os.link(abandoned, tmp_path / ("aws-" + "a" * 32 + ".jsonl"))
    exports = Exports(settings)
    try:
        with exports.write() as (stream, name):
            stream.write(b"ok")
        with pytest.raises(ServiceError, match="storage is full"), exports.write():
            pytest.fail("The file-count quota allowed a new output")
        assert len(list(tmp_path.iterdir())) == 3
        expired = time.time() - settings.export_retention - 1
        os.utime(abandoned, (expired, expired))
        exports.prune_expired()
        with exports.write() as (stream, _):
            stream.write(b"after expiry")
        assert not abandoned.exists()
        assert (tmp_path / name).read_bytes() == b"ok"
    finally:
        exports.close()


def test_oversized_write_removes_reservation_and_metadata_uses_client_export_dir(tmp_path):
    exports = Exports(
        Settings(
            export_dir=tmp_path,
            client_export_dir=Path("/exports/aws-mcp"),
            export_max_bytes=16,
        )
    )
    try:
        with (
            pytest.raises(ServiceError, match="reserved byte limit"),
            exports.write() as (stream, _),
        ):
            stream.write(b"x" * 17)
        assert not list(tmp_path.iterdir())
        with exports.write() as (stream, name):
            stream.write(b"ok\n")
            size = stream.tell()
        metadata = exports.metadata(name, size)
        assert Path(metadata["path"]) == Path("/exports/aws-mcp") / name
        assert (tmp_path / name).read_bytes() == b"ok\n"
        assert metadata["bytes"] == (tmp_path / name).stat().st_size
    finally:
        exports.close()


def test_expired_active_partial_is_not_pruned_by_another_instance(tmp_path):
    settings = Settings(export_dir=tmp_path, export_max_bytes=16, export_total_max_bytes=16)
    first, second = Exports(settings), Exports(settings)
    try:
        with first.write() as (stream, name):
            partial = tmp_path / (name + ".partial")
            expired = time.time() - settings.export_retention - 1
            os.utime(partial, (expired, expired))
            second.prune_expired()
            assert partial.exists()
            with pytest.raises(ServiceError, match="storage is full"), second.write():
                pytest.fail("An active reservation was ignored")
            stream.write(b"ok")
        assert (tmp_path / name).read_bytes() == b"ok"
    finally:
        first.close()
        second.close()


async def test_service_startup_prunes_expired_inactive_reservations(service):
    abandoned = service.settings.export_dir / ("aws-" + "c" * 32 + ".jsonl.partial")
    abandoned.write_bytes(b"reserved")
    expired = time.time() - service.settings.export_retention - 1
    os.utime(abandoned, (expired, expired))
    unrelated = service.settings.export_dir / "operator.jsonl"
    unrelated.write_bytes(b"retain")
    app = create_mcp(service).streamable_http_app()
    async with app.router.lifespan_context(app):
        for _ in range(100):
            if not abandoned.exists():
                break
            await asyncio.sleep(0.01)
        assert not abandoned.exists()
        assert unrelated.read_bytes() == b"retain"
