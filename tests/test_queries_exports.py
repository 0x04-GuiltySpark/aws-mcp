import json
import os
import stat
import time
from dataclasses import replace
from pathlib import Path

import pytest

from src.configuration import ServiceError, Settings
from src.exports import Exports
from src.queries import Query
from tests.conftest import ASSUMED_SECRET, SOURCE_SECRET, s3_stub


def query(session_id, **kwargs):
    return Query(
        session_id=session_id,
        service="s3",
        operation="ListObjectsV2",
        parameters={"Bucket": "test-bucket"},
        **kwargs,
    )


def test_pagination_limits_and_continuation(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "one"}, {"Key": "two"}, {"Key": "three"}], "IsTruncated": False},
            {"Bucket": "test-bucket"},
        )
        result = service.queries.call(query(opened, max_results=2))
        assert [item["Key"] for item in result["pages"][0]["Contents"]] == ["one", "two"]
        assert not result["complete"]
        token = result["continuation_token"]
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "one"}, {"Key": "two"}, {"Key": "three"}], "IsTruncated": False},
            {"Bucket": "test-bucket"},
        )
        resumed = service.queries.call(query(opened, max_results=2, continuation_token=token))
        assert resumed["pages"][0]["Contents"] == [{"Key": "three"}]
        assert resumed["complete"]
        stub.assert_no_pending_responses()


def test_single_page_mode_and_aws_next_token(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {
                "Contents": [{"Key": "one"}],
                "IsTruncated": True,
                "NextContinuationToken": "aws-next-token",
            },
            {"Bucket": "test-bucket"},
        )
        result = service.queries.call(query(opened, output="paginated"))
        assert result["pages"][0]["NextContinuationToken"] == "aws-next-token"
        assert result["continuation_token"]
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "two"}], "IsTruncated": False},
            {"Bucket": "test-bucket", "ContinuationToken": "aws-next-token"},
        )
        resumed = service.queries.call(
            query(opened, continuation_token=result["continuation_token"])
        )
        assert resumed["pages"][0]["Contents"] == [{"Key": "two"}]
        assert resumed["complete"]


def test_continuation_cannot_switch_account(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "one"}], "IsTruncated": True, "NextContinuationToken": "next"},
            {"Bucket": "test-bucket"},
        )
        result = service.queries.call(query(opened, output="paginated"))
    second = service.sessions.open("second")["session_id"]
    with pytest.raises(ServiceError) as error:
        service.queries.call(query(second, continuation_token=result["continuation_token"]))
    assert error.value.code == "INVALID_CONTINUATION"


def test_byte_limit_can_resume_without_losing_a_page(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "one"}], "IsTruncated": True, "NextContinuationToken": "next"},
        )
        stub.add_response(
            "list_objects_v2", {"Contents": [{"Key": "x" * 1000}], "IsTruncated": False}
        )
        result = service.queries.call(query(opened, max_bytes=1024))
        assert result["stopped_reason"] == "RESPONSE_LIMIT"
        assert result["pages_returned"] == 1
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "x" * 1000}], "IsTruncated": False},
            {"Bucket": "test-bucket", "ContinuationToken": "next"},
        )
        resumed = service.queries.call(
            query(opened, max_bytes=4096, continuation_token=result["continuation_token"])
        )
        assert resumed["complete"]
        assert resumed["pages"][0]["Contents"][0]["Key"] == "x" * 1000


def test_oversized_first_page_has_actionable_error(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2", {"Contents": [{"Key": "x" * 2000}], "IsTruncated": False}
        )
        with pytest.raises(ServiceError) as error:
            service.queries.call(query(opened, max_bytes=1024))
        assert error.value.code == "RESPONSE_LIMIT"
        assert "output=file" in str(error.value)


def test_large_export_is_incremental_sanitised_and_private(service, opened):
    with s3_stub(service, opened) as stub:
        for number in range(100):
            response = {
                "Contents": [
                    {"Key": f"object-{number}-" + SOURCE_SECRET + ASSUMED_SECRET + "x" * 16000}
                ],
                "IsTruncated": number != 99,
            }
            if number != 99:
                response["NextContinuationToken"] = str(number + 1)
            stub.add_response("list_objects_v2", response)
        result = service.queries.call(query(opened, output="file", max_results=10000))
        assert "pages" not in result
        assert result["complete"]
        assert Path(result["file"]["path"]).parent == Path("/exports/aws-mcp")
        path = service.settings.export_dir / result["file"]["path"].rsplit("/", 1)[1]
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert path.stat().st_uid == os.getuid()
        assert path.stat().st_size == result["file"]["bytes"]
        assert path.stat().st_size > 1024 * 1024
        with path.open() as stream:
            for line in stream:
                assert SOURCE_SECRET not in line
                assert ASSUMED_SECRET not in line
                assert "[REDACTED]" in line
                json.loads(line)
        assert result["pages_returned"] == 100


def test_export_limit_partial_file_and_cleanup(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "one"}], "IsTruncated": True, "NextContinuationToken": "next"},
        )
        stub.add_response(
            "list_objects_v2", {"Contents": [{"Key": "x" * 2000}], "IsTruncated": False}
        )
        result = service.queries.call(query(opened, output="file", max_bytes=1024))
    assert result["continuation_token"]
    path = service.settings.export_dir / result["file"]["path"].rsplit("/", 1)[1]
    unrelated = path.parent / "keep.jsonl"
    unrelated.write_text("keep")
    external = path.parent.parent / "external"
    external.write_text("keep")
    symlink = path.parent / ("aws-" + "a" * 32 + ".jsonl")
    symlink.symlink_to(external)
    expired = time.time() - service.settings.export_retention - 1
    os.utime(path, (expired, expired))
    service.exports.cleanup()
    assert not path.exists()
    assert unrelated.exists() and external.exists() and symlink.is_symlink()


def test_export_failure_removes_partial_file(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2", {"Contents": [{"Key": "x" * 2000}], "IsTruncated": False}
        )
        with pytest.raises(ServiceError):
            service.queries.call(query(opened, output="file", max_bytes=1024))
    assert not list(service.settings.export_dir.iterdir())


def test_export_rejects_directory_symlinks(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(OSError):
        Exports(Settings(export_dir=link))


def test_export_no_symlink_overwrite(service, tmp_path, monkeypatch):
    from unittest.mock import Mock

    outside = tmp_path / "outside"
    outside.write_text("unchanged")
    collision = service.settings.export_dir / ("aws-" + "b" * 32 + ".jsonl.partial")
    collision.symlink_to(outside)
    monkeypatch.setattr("src.exports.uuid.uuid4", lambda: Mock(hex="b" * 32))
    with pytest.raises(FileExistsError), service.exports.write():
        pass
    assert outside.read_text() == "unchanged"


def test_settings_and_query_limits(service, opened):
    with pytest.raises(ServiceError) as error:
        service.queries.call(query(opened, max_bytes=32 * 1024 * 1024))
    assert error.value.code == "INVALID_LIMIT"
    settings = replace(service.settings, query_max_results=2)
    service.queries.settings = settings
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {"Contents": [], "IsTruncated": False},
            {"Bucket": "test-bucket"},
        )
        service.queries.call(query(opened))


def test_cleanup_keeps_active_export(service):
    with service.exports.write() as (stream, name):
        stream.write(b'{"data":{}}\n')
        temporary = service.settings.export_dir / (name + ".partial")
        expired = time.time() - service.settings.export_retention - 1
        os.utime(temporary, (expired, expired))
        service.exports.cleanup()
        assert temporary.exists()
    assert (service.settings.export_dir / name).exists()


def test_no_arbitrary_export_path(service, opened):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Query(
            session_id=opened,
            service="s3",
            operation="ListBuckets",
            output="file",
            path="../../credentials",
        )


def test_native_page_size_is_preserved(service, opened):
    request = query(opened, max_results=20)
    request.parameters["MaxKeys"] = 3
    with s3_stub(service, opened) as stub:
        stub.add_response(
            "list_objects_v2",
            {"Contents": [], "IsTruncated": False},
            {"Bucket": "test-bucket", "MaxKeys": 3},
        )
        service.queries.call(request)
