import asyncio
import base64
import json
import logging
import threading

import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from server import create_mcp
from src.security import REDACTED, Redactor, SafeFormatter
from tests.conftest import ASSUMED_SECRET, SOURCE_SECRET, s3_stub


def test_structural_and_literal_redaction_preserves_pagination():
    redactor = Redactor()
    redactor.register(SOURCE_SECRET, ASSUMED_SECRET)
    payload = {
        "AccessKeyId": "unknown",
        "SecretAccessKey": "unknown",
        "SessionToken": "unknown",
        "Credentials": {"Other": "value"},
        "Password": "unknown",
        "NextToken": "legitimate",
        "ContinuationToken": "legitimate",
        "NextContinuationToken": "legitimate",
        "ClientRequestToken": "legitimate",
        "resource": {"message": SOURCE_SECRET, ASSUMED_SECRET: ASSUMED_SECRET},
    }
    safe = redactor.data(payload)
    for name in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Credentials", "Password"):
        assert safe[name] == REDACTED
    for name in ("NextToken", "ContinuationToken", "NextContinuationToken", "ClientRequestToken"):
        assert safe[name] == "legitimate"
    assert SOURCE_SECRET not in json.dumps(safe) and ASSUMED_SECRET not in json.dumps(safe)


def test_exception_logging_is_sanitised():
    redactor = Redactor()
    redactor.register(SOURCE_SECRET)
    formatter = SafeFormatter(redactor)
    try:
        raise ValueError("private " + SOURCE_SECRET)
    except ValueError:
        import sys

        record = logging.LogRecord(
            "test", logging.ERROR, "", 0, 'Password="unknown" %s', (SOURCE_SECRET,), sys.exc_info()
        )
    text = formatter.format(record)
    assert SOURCE_SECRET not in text and "unknown" not in text


def test_binary_fields_are_sanitised_before_encoding():
    redactor = Redactor()
    redactor.register(SOURCE_SECRET)
    safe = redactor.data({"Blob": b"\x00" + SOURCE_SECRET.encode() + b"\xff"})
    decoded = base64.b64decode(safe["Blob"]["data"])
    assert SOURCE_SECRET.encode() not in decoded
    assert decoded == b"\x00[REDACTED]\xff"
    safe_json = redactor.data({"Blob": b'{"SecretAccessKey":"unknown","NextToken":"keep"}'})
    decoded_json = json.loads(base64.b64decode(safe_json["Blob"]["data"]))
    assert decoded_json == {"SecretAccessKey": REDACTED, "NextToken": "keep"}


async def test_access_denied_returned_without_source_credentials(service, opened):
    with s3_stub(service, opened) as stub:
        stub.add_client_error(
            "list_objects_v2",
            service_error_code="AccessDenied",
            service_message="Denied " + SOURCE_SECRET,
            http_status_code=400,
        )
        mcp = create_mcp(service)
        result = await mcp.call_tool(
            "aws_call",
            {
                "request": {
                    "session_id": opened,
                    "service": "s3",
                    "operation": "ListObjectsV2",
                    "parameters": {"Bucket": "test"},
                }
            },
        )
    assert result.isError
    assert result.structuredContent["error"]["aws_code"] == "AccessDenied"
    assert result.structuredContent["error"]["http_status"] == 400
    assert result.structuredContent["query"]["account"] == "111111111111"
    assert result.structuredContent["query"]["region"] == "eu-west-1"
    assert SOURCE_SECRET not in result.model_dump_json()


@pytest.mark.parametrize(
    "aws_code,status,headers,code,seconds",
    [
        ("SlowDown", 503, {"retry-after": "12"}, "RATE_LIMITED", 12),
        ("RequestLimitExceeded", 503, {}, "RATE_LIMITED", None),
        ("Unfamiliar", 429, {}, "RATE_LIMITED", None),
        ("LimitExceededException", 400, {}, "AWS_ERROR", None),
    ],
)
async def test_rate_limits_say_how_long_to_wait(service, aws_code, status, headers, code, seconds):
    calls = []

    def fail():
        calls.append(1)
        raise ClientError(
            {
                "Error": {"Code": aws_code, "Message": "From AWS."},
                "ResponseMetadata": {"HTTPStatusCode": status, "HTTPHeaders": headers},
            },
            "ListObjectsV2",
        )

    error = (await service.invoke(fail)).structuredContent["error"]
    assert error["code"] == code and error["aws_code"] == aws_code
    assert error.get("retry_after_seconds") == seconds
    assert error.get("aws_message", error["message"]) == "From AWS."
    if code == "RATE_LIMITED":
        assert (f"{seconds} seconds" if seconds else "a minute") in error["message"]
    assert len(calls) == 1


async def test_batch_partial_failures_and_attribution(service, opened):
    mcp = create_mcp(service)
    with s3_stub(service, opened) as stub:
        stub.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False})
        result = await mcp.call_tool(
            "aws_batch_call",
            {
                "requests": [
                    {
                        "session_id": opened,
                        "service": "s3",
                        "operation": "ListObjectsV2",
                        "parameters": {"Bucket": "test"},
                    },
                    {"session_id": "unknown", "service": "s3", "operation": "ListBuckets"},
                    {"service": "s3", "operation": "ListBuckets"},
                ]
            },
        )
    results = result.structuredContent["results"]
    assert [item["is_error"] for item in results] == [False, True, True]
    assert results[0]["result"]["query"]["account"] == "111111111111"
    assert results[1]["result"]["error"]["code"] == "SESSION_NOT_FOUND"
    assert results[2]["result"]["error"]["code"] == "INVALID_ARGUMENT"


async def test_region_discovery_requires_account_permission(service, opened):
    with service.sessions.use(opened) as active:
        client = service.sessions.client(active, "ec2", "eu-west-1")
    with Stubber(client) as stub:
        stub.add_client_error(
            "describe_regions",
            service_error_code="UnauthorizedOperation",
            service_message="Not permitted",
        )
        result = await create_mcp(service).call_tool("aws_list_regions", {"session_id": opened})
    assert result.isError
    assert result.structuredContent["error"]["aws_code"] == "UnauthorizedOperation"


async def test_sdk_discovery_needs_no_session(service):
    mcp = create_mcp(service)
    services = await mcp.call_tool("aws_list_services", {})
    assert "s3" in services.structuredContent["services"]
    operations = await mcp.call_tool(
        "aws_list_operations", {"service_name": "s3", "operation": "ListObjectsV2"}
    )
    assert "Bucket" in operations.structuredContent["input"]["required"]


async def test_disconnect_does_not_release_active_capacity(service):
    service.capacity = threading.BoundedSemaphore(1)
    started = threading.Event()
    finish = threading.Event()

    def slow():
        started.set()
        finish.wait(5)
        return {"ok": True}

    task = asyncio.create_task(service.invoke(slow))
    await asyncio.to_thread(started.wait, 5)
    busy = await service.invoke(lambda: {})
    assert busy.structuredContent["error"]["code"] == "SERVICE_BUSY"
    finish.set()
    await task


async def test_batch_queries_keep_accounts_independent(service, opened):
    other = service.sessions.open("second")["session_id"]
    result = await create_mcp(service).call_tool(
        "aws_batch_call",
        {
            "requests": [
                {"session_id": session_id, "service": "sts", "operation": "GetCallerIdentity"}
                for session_id in (opened, other)
            ]
        },
    )
    results = result.structuredContent["results"]
    assert [item["is_error"] for item in results] == [False, False]
    assert [item["result"]["query"]["account"] for item in results] == [
        "111111111111",
        "222222222222",
    ]
    assert [item["result"]["pages"][0]["Account"] for item in results] == [
        "111111111111",
        "222222222222",
    ]


async def test_transport_disconnect_keeps_sdk_capacity_until_completion(service):
    service.capacity = threading.BoundedSemaphore(1)
    started = threading.Event()
    finish = threading.Event()

    def slow():
        started.set()
        finish.wait(5)
        return {"ok": True}

    task = asyncio.ensure_future(asyncio.shield(service.invoke(slow)))
    await asyncio.to_thread(started.wait, 5)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    busy = await service.invoke(lambda: {})
    assert busy.structuredContent["error"]["code"] == "SERVICE_BUSY"
    finish.set()
    # Wait for the shielded worker to release capacity without issuing another operation.
    for _ in range(100):
        if service.capacity.acquire(blocking=False):
            service.capacity.release()
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("Completed worker did not release capacity")
