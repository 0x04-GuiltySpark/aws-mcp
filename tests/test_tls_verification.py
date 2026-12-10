"""TLS overrides must be explicit, warned about and isolated from verified clients."""

import pytest
from botocore.exceptions import SSLError
from botocore.stub import Stubber
from pydantic import ValidationError

from server import create_mcp
from src.configuration import INSECURE_TLS_WARNING
from src.queries import Query


def request(session_id, **options):
    return {
        "session_id": session_id,
        "service": "s3",
        "operation": "ListObjectsV2",
        "parameters": {"Bucket": "test"},
    } | options


@pytest.mark.parametrize("field", ["verify", "operator_approved"])
@pytest.mark.parametrize("value", ["false", "true", 0, 1, None])
def test_tls_flags_require_actual_booleans(field, value):
    with pytest.raises(ValidationError):
        Query.model_validate(request("unused", **{field: value}))


async def test_unverified_request_requires_approval_before_client_creation(
    service, opened, monkeypatch
):
    def unexpected_client(*args, **kwargs):
        raise AssertionError("Unapproved TLS override reached SDK client creation")

    monkeypatch.setattr(service.sessions, "client", unexpected_client)
    result = await create_mcp(service).call_tool(
        "aws_call", {"request": request(opened, verify=False)}
    )
    assert result.isError
    assert result.structuredContent["error"]["code"] == "OPERATOR_APPROVAL_REQUIRED"
    assert result.structuredContent["warnings"] == [INSECURE_TLS_WARNING]


def test_tls_client_cache_isolated_by_mode_region_and_session(service, opened):
    other = service.sessions.open("second")["session_id"]
    with service.sessions.use(opened) as active:
        verified = service.sessions.client(active, "s3", "eu-west-1")
        unverified = service.sessions.client(active, "s3", "eu-west-1", verify=False)
        another_region = service.sessions.client(active, "s3", "me-central-1")
        assert unverified is not verified
        assert service.sessions.client(active, "s3", "eu-west-1") is verified
        assert service.sessions.client(active, "s3", "eu-west-1", verify=False) is unverified
        assert verified._endpoint.http_session._verify is True
        assert unverified._endpoint.http_session._verify is False
        assert another_region._endpoint.http_session._verify is True
    with service.sessions.use(other) as active:
        other_account = service.sessions.client(active, "s3", "eu-west-1")
        assert other_account is not verified
        assert other_account._endpoint.http_session._verify is True


async def test_certificate_failure_needs_explicit_fallback_and_does_not_change_default(
    service, opened, monkeypatch, caplog
):
    with service.sessions.use(opened) as active:
        verified = service.sessions.client(active, "s3", "eu-west-1")
        unverified = service.sessions.client(active, "s3", "eu-west-1", verify=False)
    attempts = []

    def certificate_failure(*args, **kwargs):
        attempts.append(True)
        raise SSLError(endpoint_url=verified.meta.endpoint_url, error="certificate has expired")

    monkeypatch.setattr(verified, "_make_api_call", certificate_failure)
    mcp = create_mcp(service)
    first = await mcp.call_tool("aws_call", {"request": request(opened)})
    assert first.isError
    assert first.structuredContent["error"]["code"] == "AWS_SDK_ERROR"
    assert first.structuredContent["query"]["verify"] is True
    assert "warnings" not in first.structuredContent
    assert len(attempts) == 1

    with Stubber(unverified) as stub:
        stub.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False})
        fallback = await mcp.call_tool(
            "aws_call",
            {"request": request(opened, verify=False, operator_approved=True)},
        )
        stub.assert_no_pending_responses()
    assert not fallback.isError
    assert fallback.structuredContent["warnings"] == [INSECURE_TLS_WARNING]
    assert fallback.structuredContent["query"]["verify"] is False
    assert fallback.structuredContent["query"]["operator_approved"] is True
    assert INSECURE_TLS_WARNING in caplog.text

    next_call = await mcp.call_tool("aws_call", {"request": request(opened)})
    assert next_call.isError
    assert next_call.structuredContent["query"]["verify"] is True
    assert len(attempts) == 2


async def test_unverified_aws_errors_preserve_warning_and_attribution(service, opened):
    with service.sessions.use(opened) as active:
        client = service.sessions.client(active, "s3", "eu-west-1", verify=False)
    with Stubber(client) as stub:
        stub.add_client_error("list_objects_v2", service_error_code="AccessDenied")
        result = await create_mcp(service).call_tool(
            "aws_call",
            {"request": request(opened, verify=False, operator_approved=True)},
        )
    assert result.isError
    assert result.structuredContent["error"]["aws_code"] == "AccessDenied"
    assert result.structuredContent["warnings"] == [INSECURE_TLS_WARNING]
    assert result.structuredContent["query"]["account"] == "111111111111"
    assert result.structuredContent["query"]["verify"] is False


async def test_batch_requires_approval_per_item_and_preserves_verified_default(service, opened):
    with service.sessions.use(opened) as active:
        verified = service.sessions.client(active, "s3", "eu-west-1")
        unverified = service.sessions.client(active, "s3", "eu-west-1", verify=False)
    with Stubber(verified) as secure_stub, Stubber(unverified) as insecure_stub:
        secure_stub.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False})
        insecure_stub.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False})
        result = await create_mcp(service).call_tool(
            "aws_batch_call",
            {
                "requests": [
                    request(opened, verify=False, operator_approved=True),
                    request(opened, verify=False),
                    request(opened),
                ]
            },
        )
        secure_stub.assert_no_pending_responses()
        insecure_stub.assert_no_pending_responses()
    items = result.structuredContent["results"]
    assert [item["is_error"] for item in items] == [False, True, False]
    assert items[0]["result"]["warnings"] == [INSECURE_TLS_WARNING]
    assert items[1]["result"]["error"]["code"] == "OPERATOR_APPROVAL_REQUIRED"
    assert items[2]["result"]["query"]["verify"] is True
    assert "warnings" not in items[2]["result"]


def test_unverified_file_export_returns_warning(service, opened):
    with service.sessions.use(opened) as active:
        client = service.sessions.client(active, "s3", "eu-west-1", verify=False)
    with Stubber(client) as stub:
        stub.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False})
        result = service.queries.call(
            Query.model_validate(
                request(opened, verify=False, operator_approved=True, output="file")
            )
        )
    assert "file" in result
    assert result["warnings"] == [INSECURE_TLS_WARNING]
