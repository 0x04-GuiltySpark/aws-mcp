"""SDK calls, bounded pagination and page-at-a-time JSONL exports."""

import hashlib
import json
import logging
import time
from typing import Literal

import jmespath
from botocore.paginate import TokenDecoder, TokenEncoder
from botocore.response import StreamingBody
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from src.configuration import INSECURE_TLS_WARNING, ServiceError, Settings
from src.exports import Exports
from src.security import Redactor
from src.sessions import Sessions

INLINE_CEILING = 16 * 1024 * 1024
FILE_CEILING = 4 * 1024 * 1024 * 1024
RESULT_CEILING = 10000000
logger = logging.getLogger("aws_mcp")


class _BaseQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: str
    service: str
    operation: str
    parameters: dict = Field(default_factory=dict)
    region: str | None = None
    verify: StrictBool = Field(
        default=True,
        description="Verify TLS certificates. Disabling verification is insecure and requires explicit operator approval for this request.",
    )
    operator_approved: StrictBool = Field(
        default=False,
        description="Acknowledge existing explicit operator approval for verify=False; this flag does not itself grant approval.",
    )
    max_results: int | None = Field(default=None, ge=1, le=RESULT_CEILING)
    continuation_token: str | None = Field(default=None, max_length=32768)


class Query(_BaseQuery):
    output: Literal["inline", "paginated", "file"] = "inline"
    max_bytes: int | None = Field(default=None, ge=1024, le=FILE_CEILING)


class InlineQuery(_BaseQuery):
    output: Literal["inline", "paginated"] = "inline"
    max_bytes: int | None = Field(default=None, ge=1024, le=INLINE_CEILING)


def operation_method(client, operation: str):
    for method, name in client.meta.method_to_api_mapping.items():
        if operation in (method, name):
            return method
    raise ServiceError("INVALID_OPERATION", "Use an operation returned by aws_list_operations.")


def close_streams(value):
    if isinstance(value, StreamingBody):
        value.close()
        raise ServiceError(
            "UNSUPPORTED_STREAM",
            "Streaming AWS bodies are unsupported. Use a paginated metadata/query operation.",
        )
    if isinstance(value, dict):
        for item in value.values():
            close_streams(item)
    elif isinstance(value, list):
        for item in value:
            close_streams(item)


def check_result_count(value, max_results):
    if isinstance(value, list):
        if len(value) > max_results:
            raise ServiceError(
                "RESULT_LIMIT",
                "This operation has no SDK paginator and returned more than max_results. Increase max_results or use AWS-side filters/native pagination.",
                max_results=max_results,
            )
        for item in value:
            check_result_count(item, max_results)
    elif isinstance(value, dict):
        for item in value.values():
            check_result_count(item, max_results)


class Queries:
    def __init__(
        self,
        settings: Settings,
        sessions: Sessions,
        redactor: Redactor,
        exports: Exports | None,
    ):
        self.settings = settings
        self.sessions = sessions
        self.redactor = redactor
        self.exports = exports

    def call(self, query: Query | InlineQuery):
        if query.output == "file" and (
            not self.settings.enable_file_export or self.exports is None
        ):
            raise ServiceError(
                "INVALID_ARGUMENT",
                "File output is disabled; use inline or paginated output.",
            )
        if not query.verify and not query.operator_approved:
            raise ServiceError(
                "OPERATOR_APPROVAL_REQUIRED",
                "verify=False is insecure and requires explicit operator approval covering this request. Only then set operator_approved=True.",
            )
        max_results = query.max_results or self.settings.query_max_results
        max_bytes = query.max_bytes or (
            self.settings.export_max_bytes
            if query.output == "file"
            else self.settings.response_max_bytes
        )
        if query.output == "file" and max_bytes > self.settings.export_max_bytes:
            raise ServiceError("INVALID_LIMIT", "File output exceeds the configured export limit.")
        if query.output != "file" and max_bytes > INLINE_CEILING:
            message = (
                "Inline responses are limited to 16 MiB. Use output=file for larger results."
                if self.settings.enable_file_export
                else "Inline responses are limited to 16 MiB."
            )
            raise ServiceError("INVALID_LIMIT", message)
        with self.sessions.use(query.session_id) as session:
            region = query.region or session.profile.role["region"]
            if not query.verify:
                logger.warning(
                    "%s profile=%s account=%s region=%s service=%s operation=%s",
                    INSECURE_TLS_WARNING,
                    session.profile.name,
                    session.account,
                    region,
                    query.service,
                    query.operation,
                )
            client = self.sessions.client(session, query.service, region, verify=query.verify)
            method = operation_method(client, query.operation)
            metadata = {
                "session_id": session.session_id,
                "profile": session.profile.name,
                "account": session.account,
                "arn": session.arn,
                "region": region,
                "service": query.service,
                "operation": client.meta.method_to_api_mapping[method],
                "verify": query.verify,
                "operator_approved": query.operator_approved,
            }
            fingerprint = hashlib.sha256(
                json.dumps(
                    {
                        "account": session.account,
                        "role": session.profile.role["role_arn"],
                        "region": region,
                        "service": query.service,
                        "operation": method,
                        "parameters": query.parameters,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()
            starting_token = None
            if query.continuation_token:
                try:
                    token = TokenDecoder().decode(query.continuation_token)
                    if token["query"] != fingerprint or not isinstance(token["sdk"], str):
                        raise ValueError
                    starting_token = token["sdk"]
                except (ValueError, KeyError, TypeError, UnicodeError):
                    raise ServiceError(
                        "INVALID_CONTINUATION",
                        "Continuation token must belong to the same role, region, operation and parameters.",
                    ) from None
            deadline = time.monotonic() + self.settings.request_timeout
            pages, paginator = self._pages(client, method, query, max_results, starting_token)
            if query.output == "file":
                with self.exports.write(max_bytes) as (stream, name):
                    result = self._consume(
                        pages,
                        paginator,
                        query,
                        metadata,
                        fingerprint,
                        starting_token,
                        max_bytes,
                        deadline,
                        session.sdk.get_credentials(),
                        max_results,
                        stream,
                    )
                    size = stream.tell()
                return result | {"file": self.exports.metadata(name, size)}
            return self._consume(
                pages,
                paginator,
                query,
                metadata,
                fingerprint,
                starting_token,
                max_bytes,
                deadline,
                session.sdk.get_credentials(),
                max_results,
            )

    def _pages(self, client, method, query, max_results, starting_token):
        if "PaginationConfig" in query.parameters:
            raise ServiceError(
                "INVALID_ARGUMENT",
                "Use max_results and continuation_token tool parameters instead of SDK PaginationConfig.",
            )
        if client.can_paginate(method):
            paginator = client.get_paginator(method)
            config = {"MaxItems": max_results}
            # Preserve native page-size parameters; each AWS API has different limits.
            # MaxItems bounds returned primary results and the SDK retains an offset
            # in its resume token when an AWS page contains more items than requested.
            if starting_token:
                config["StartingToken"] = starting_token
            iterator = paginator.paginate(**query.parameters, PaginationConfig=config)
            return iterator, paginator
        if starting_token:
            raise ServiceError(
                "INVALID_CONTINUATION",
                "This operation has no SDK paginator; use its native continuation parameters.",
            )

        def single_page():
            yield getattr(client, method)(**query.parameters)

        return single_page(), None

    def _next_token(self, paginator, page, iterator):
        if iterator.resume_token:
            return iterator.resume_token
        config = paginator._pagination_cfg
        if config.get("more_results") and not jmespath.search(config["more_results"], page):
            return None
        inputs = config["input_token"]
        outputs = config["output_token"]
        if isinstance(inputs, str):
            inputs = [inputs]
        if isinstance(outputs, str):
            outputs = [outputs]
        values = {
            key: jmespath.search(expression, page)
            for key, expression in zip(inputs, outputs, strict=True)
        }
        if not any(value is not None for value in values.values()):
            return None
        return TokenEncoder().encode(values)

    def _consume(
        self,
        iterator,
        paginator,
        query,
        metadata,
        fingerprint,
        starting_token,
        max_bytes,
        deadline,
        credentials,
        max_results,
        stream=None,
    ):
        result = {
            "query": metadata,
            "pages_returned": 0,
            "continuation_token": None,
            "complete": True if paginator else None,
            "pagination": "sdk" if paginator else "native_parameters",
        }
        if not query.verify:
            result["warnings"] = [INSECURE_TLS_WARNING]
        pages = []
        written = 0
        token = starting_token
        stop_reason = None
        # Reserve space for metadata, continuation and MCP's text/structured representations.
        data_limit = max_bytes - min(4096, max_bytes // 4)
        for page in iterator:
            self.redactor.credentials(credentials)
            close_streams(page)
            if paginator is None:
                check_result_count(page, max_results)
            encoded = self.redactor.encode({"data": page}) + b"\n"
            if written + len(encoded) > data_limit:
                stop_reason = "RESPONSE_LIMIT"
                break
            if stream is None:
                pages.append(json.loads(encoded)["data"])
            else:
                stream.write(encoded)
            written += len(encoded)
            result["pages_returned"] += 1
            token = self._next_token(paginator, page, iterator) if paginator else None
            if (
                query.output == "paginated"
                or time.monotonic() >= deadline
                or result["pages_returned"] >= 100000
            ):
                if token:
                    stop_reason = "PAGE_BOUNDARY" if query.output == "paginated" else "QUERY_BUDGET"
                break
        if stop_reason == "RESPONSE_LIMIT" and not result["pages_returned"]:
            message = (
                "One AWS page exceeds max_bytes. Increase max_bytes, reduce max_results, apply AWS-side filters or use output=file."
                if self.settings.enable_file_export
                else "One AWS page exceeds max_bytes. Increase max_bytes, reduce max_results or apply AWS-side filters."
            )
            raise ServiceError(
                "RESPONSE_LIMIT",
                message,
                max_bytes=max_bytes,
                required_page_bytes=len(encoded),
                query=metadata,
            )
        if token:
            result["continuation_token"] = TokenEncoder().encode(
                {"query": fingerprint, "sdk": token}
            )
            result["complete"] = False
        if stop_reason:
            result["stopped_reason"] = stop_reason
        if stream is None:
            result["pages"] = pages
        result["data_bytes"] = written
        return result
