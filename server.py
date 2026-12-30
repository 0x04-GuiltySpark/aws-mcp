"""Private Streamable HTTP MCP endpoint for explicitly selected AWS identities."""

import asyncio
import json
import logging
import os
import socket
import time
from contextlib import asynccontextmanager
from threading import BoundedSemaphore

import botocore.session
import uvicorn
from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import ValidationError
from starlette.responses import JSONResponse

from src.configuration import (
    ENV_PREFIX,
    INSECURE_TLS_WARNING,
    SERVICE,
    Profiles,
    ServiceError,
    Settings,
)
from src.errors import aws_failure
from src.exports import Exports
from src.http_boundary import SanitisedHTTP
from src.keys import SettingError, read_key
from src.queries import InlineQuery, Queries, Query
from src.security import Redactor, configure_logging
from src.sessions import Sessions
from src.transfer import VaultClient, parse_admin_url

DEFAULT_PORT = 8000
logger = logging.getLogger("aws_mcp")


def parse_port(raw: str | None = None) -> int:
    value = os.environ.get("AWS_MCP_PORT", str(DEFAULT_PORT)) if raw is None else raw
    value = value.strip()
    if not value.isdigit():
        raise ValueError("AWS_MCP_PORT must be an integer between 1 and 65535.")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("AWS_MCP_PORT must be an integer between 1 and 65535.")
    return port


def parse_allowed_hosts(port: int, raw: str | None = None) -> tuple[list[str], list[str]]:
    hostname = socket.gethostname()
    extra = os.environ.get("AWS_MCP_ALLOWED_HOSTS", "") if raw is None else raw
    hosts = [f"{hostname}:{port}", "localhost:*", "127.0.0.1:*"]
    origins = [f"http://{hostname}:{port}", "http://localhost:*", "http://127.0.0.1:*"]
    for item in extra.split(","):
        entry = item.strip()
        if not entry:
            continue
        host_port = entry if ":" in entry else f"{entry}:{port}"
        if host_port not in hosts:
            hosts.append(host_port)
        origin = f"http://{host_port}"
        if origin not in origins:
            origins.append(origin)
    return hosts, origins


class Service:
    def __init__(self, settings: Settings, profiles: Profiles, redactor: Redactor):
        self.settings = settings
        self.redactor = redactor
        self.profiles = profiles
        self.sessions = Sessions(settings, profiles, redactor)
        self.exports = Exports(settings) if settings.enable_file_export else None
        self.queries = Queries(settings, self.sessions, redactor, self.exports)
        self.capacity = BoundedSemaphore(settings.max_concurrency)
        self.sdk = botocore.session.Session()
        self.sdk.set_config_variable("config_file", "/dev/null")
        self.sdk.set_config_variable("credentials_file", "/dev/null")

    def result(self, value, error=False):
        safe = self.redactor.data(value)
        return CallToolResult(
            isError=error,
            content=[TextContent(type="text", text=json.dumps(safe, ensure_ascii=False))],
            structuredContent=safe,
        )

    async def invoke(self, action, **context):
        if not self.capacity.acquire(blocking=False):
            return self.result(
                {
                    "error": {
                        "code": "SERVICE_BUSY",
                        "message": (
                            "This MCP server is already running its maximum number of queries "
                            f"({self.settings.max_concurrency}), so this one was not sent to AWS. Retry when "
                            "one finishes, or use aws_batch_call, which queues its own requests."
                        ),
                        "execution_started": False,
                    }
                },
                True,
            )
        started = time.monotonic()
        try:
            value = await asyncio.to_thread(action)
            if "query" in value:
                context = value["query"]
            elif "session_id" in value:
                context |= {
                    key: value[key]
                    for key in ("session_id", "profile", "account", "region")
                    if key in value
                }
            logger.info("query=%s duration=%.3fs status=ok", context, time.monotonic() - started)
            return self.result(value)
        except ServiceError as error:
            details = {"code": error.code, "message": str(error)} | error.details
        except ClientError as error:
            details = aws_failure(error)
        except (ValidationError, ParamValidationError) as error:
            details = {"code": "INVALID_ARGUMENT", "message": str(error)}
        except BotoCoreError as error:
            details = {
                "code": "AWS_SDK_ERROR",
                "message": str(error),
                "execution_status": "uncertain; do not automatically replay",
            }
        except Exception as error:
            # Unexpected exceptions can contain SDK request objects or private config.
            details = {
                "code": "INTERNAL_ERROR",
                "message": f"The MCP server failed unexpectedly ({type(error).__name__}). The operation was not retried.",
            }
        finally:
            # Cancellation does not release capacity while a worker is still issuing AWS calls.
            # invoke is shielded at the tool boundary below.
            self.capacity.release()
        if context.get("session_id"):
            try:
                identity = self.sessions.info(context["session_id"])
                context |= {key: identity[key] for key in ("profile", "account", "arn")}
                if not context.get("region"):
                    context["region"] = identity["region"]
            except ServiceError:
                pass
        logger.warning(
            "query=%s duration=%.3fs error=%s", context, time.monotonic() - started, details
        )
        result = {"error": details, "query": context}
        if context.get("verify") is False:
            result["warnings"] = [INSECURE_TLS_WARNING]
        return self.result(result, True)

    def operations(self, service: str, operation: str | None):
        model = self.sdk.get_service_model(service)
        if operation is None:
            return {"service": service, "operations": model.operation_names}
        if operation not in model.operation_names:
            raise ServiceError(
                "INVALID_OPERATION", "Select an SDK operation name from aws_list_operations."
            )
        selected = model.operation_model(operation)
        return {
            "service": service,
            "operation": operation,
            "input": describe_shape(selected.input_shape),
        }


def describe_shape(shape, depth=0):
    if shape is None:
        return None
    result = {"type": shape.type_name}
    if depth >= 5:
        return result | {"shape": shape.name}
    if shape.type_name == "structure":
        result["required"] = shape.required_members
        result["members"] = {
            name: describe_shape(member, depth + 1) for name, member in shape.members.items()
        }
    elif shape.type_name == "list":
        result["items"] = describe_shape(shape.member, depth + 1)
    elif shape.type_name == "map":
        result["keys"] = describe_shape(shape.key, depth + 1)
        result["values"] = describe_shape(shape.value, depth + 1)
    if "enum" in shape.metadata:
        result["enum"] = shape.metadata["enum"]
    return result


def create_mcp(service: Service, port: int = DEFAULT_PORT, allowed_hosts_raw: str | None = None):
    file_export_enabled = service.settings.enable_file_export and service.exports is not None
    if service.exports is not None:
        service.exports.prune_expired()

    @asynccontextmanager
    async def lifespan(mcp):
        async def maintenance():
            interval = (
                min(60, service.settings.export_retention) if service.exports is not None else 60
            )
            while True:
                try:
                    if service.exports is not None:
                        await asyncio.to_thread(service.exports.prune_expired)
                    service.sessions.list()
                except OSError:
                    logger.warning(
                        "Export maintenance failed; check directory permissions and storage."
                    )
                await asyncio.sleep(interval)

        task = asyncio.create_task(maintenance())
        try:
            yield {}
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    allowed_hosts, allowed_origins = parse_allowed_hosts(port, allowed_hosts_raw)
    output_guidance = (
        "Use inline or paginated output for clients without shared filesystem access. File output is available for deployments with a shared export directory."
        if file_export_enabled
        else "Use inline or paginated output."
    )
    mcp = FastMCP(
        "aws",
        stateless_http=True,
        json_response=True,
        lifespan=lifespan,
        instructions=(
            "Select an explicit profile with aws_open_session and retain its verified identity. "
            "Every AWS query requires session_id. SESSION_NOT_FOUND/SESSION_EXPIRED requires "
            "reopening that profile and verifying identity. Never replay an operation with "
            "uncertain execution status. After RATE_LIMITED, wait retry_after_seconds, or at least "
            f"a minute if absent, before any further call. {output_guidance} AWS IAM governs permitted operations. "
            "TLS verification defaults to True for every request. verify=False is insecure and "
            "not recommended; use it only with explicit operator approval covering the request "
            "and operator_approved=True. This acknowledgement does not grant approval. Never "
            "fall back automatically in the server."
        ),
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
        ),
    )
    inspection = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)

    async def run(action, **context):
        # An HTTP disconnect must not make an in-flight thread look finished.
        return await asyncio.shield(service.invoke(action, **context))

    @mcp.tool(annotations=inspection)
    async def aws_list_profiles() -> CallToolResult:
        """Discover eligible named direct AssumeRole profiles; source credentials stay private."""

        def profiles():
            available, warnings = service.profiles.load()
            result = {"profiles": [profile.metadata() for profile in available.values()]}
            return result | ({"warnings": warnings} if warnings else {})

        return await run(profiles)

    @mcp.tool()
    async def aws_open_session(profile: str) -> CallToolResult:
        """Open an explicitly selected profile and verify account/role using STS."""
        return await run(lambda: service.sessions.open(profile), profile=profile)

    @mcp.tool(annotations=inspection)
    async def aws_list_sessions() -> CallToolResult:
        """List active AWS sessions and their verified identities."""
        return await run(lambda: {"sessions": service.sessions.list()})

    @mcp.tool(annotations=inspection)
    async def aws_session_info(session_id: str) -> CallToolResult:
        """Inspect one explicit session; expired sessions must be reopened explicitly."""
        return await run(lambda: service.sessions.info(session_id), session_id=session_id)

    @mcp.tool()
    async def aws_close_session(session_id: str) -> CallToolResult:
        """Close one explicit AWS session and release cached SDK clients."""
        return await run(lambda: service.sessions.close(session_id), session_id=session_id)

    @mcp.tool(annotations=inspection)
    async def aws_list_regions(session_id: str, region: str | None = None) -> CallToolResult:
        """Query EC2 DescribeRegions with the selected role; IAM denials are returned."""
        return await run(
            lambda: service.queries.call(
                Query(
                    session_id=session_id, service="ec2", operation="DescribeRegions", region=region
                )
            ),
            session_id=session_id,
            service="ec2",
            operation="DescribeRegions",
        )

    @mcp.tool(annotations=inspection)
    async def aws_list_services() -> CallToolResult:
        """List services in the installed SDK without querying an AWS account."""
        return await run(lambda: {"services": service.sdk.get_available_services()})

    @mcp.tool(annotations=inspection)
    async def aws_list_operations(
        service_name: str, operation: str | None = None
    ) -> CallToolResult:
        """List SDK operation names, or inspect a selected operation's input shape."""
        return await run(
            lambda: service.operations(service_name, operation),
            service=service_name,
            operation=operation,
        )

    call_annotations = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)
    query_model = Query if file_export_enabled else InlineQuery

    async def execute_call(request: Query | InlineQuery) -> CallToolResult:
        return await run(
            lambda: service.queries.call(request),
            session_id=request.session_id,
            service=request.service,
            operation=request.operation,
            region=request.region,
            verify=request.verify,
            operator_approved=request.operator_approved,
        )

    if file_export_enabled:

        @mcp.tool(annotations=call_annotations)
        async def aws_call(request: Query) -> CallToolResult:
            """Execute an SDK operation under session_id. IAM is the authority. inline returns bounded pages; paginated returns one bounded SDK page; file streams sanitised JSONL pages to the shared export directory. Pass continuation_token with the same query to continue. max_results counts the SDK paginator's primary result collection; max_bytes bounds encoded page data. Native pagination parameters remain usable for operations without SDK paginators. verify defaults to True; verify=False is insecure and requires explicit operator approval and operator_approved=True for this request. Responses warn when verification is disabled; it never persists to subsequent requests."""
            return await execute_call(request)

    else:

        @mcp.tool(annotations=call_annotations)
        async def aws_call(request: InlineQuery) -> CallToolResult:
            """Execute an SDK operation under session_id. IAM is the authority. inline returns bounded pages; paginated returns one bounded SDK page. Pass continuation_token with the same query to continue. max_results counts the SDK paginator's primary result collection; max_bytes bounds encoded page data. Native pagination parameters remain usable for operations without SDK paginators. verify defaults to True; verify=False is insecure and requires explicit operator approval and operator_approved=True for this request. Responses warn when verification is disabled; it never persists to subsequent requests."""
            return await execute_call(request)

    @mcp.tool(annotations=call_annotations)
    async def aws_batch_call(requests: list[dict]) -> CallToolResult:
        """Execute bounded independent queries across explicit sessions; preserve partial failures. Each item defaults to verify=True. verify=False is insecure and requires explicit operator approval and operator_approved=True on that item; warnings are returned per item."""
        if not requests or len(requests) > service.settings.batch_max_calls:
            return service.result(
                {
                    "error": {
                        "code": "BATCH_LIMIT",
                        "message": f"Supply 1–{service.settings.batch_max_calls} requests.",
                    }
                },
                True,
            )
        # Bound orchestration as well as SDK execution. Preserve input ordering and index.
        semaphore = asyncio.Semaphore(service.settings.max_concurrency)
        response_bytes = 0

        async def item(index, request):
            nonlocal response_bytes
            async with semaphore:
                result = await run(
                    lambda: service.queries.call(query_model.model_validate(request)),
                    index=index,
                    session_id=request.get("session_id"),
                    service=request.get("service"),
                    operation=request.get("operation"),
                    region=request.get("region"),
                    verify=request.get("verify", True),
                    operator_approved=request.get("operator_approved", False),
                )
                encoded_bytes = len(service.redactor.encode(result.structuredContent))
                if response_bytes + encoded_bytes > 16 * 1024 * 1024:
                    batch_limit_message = (
                        "Combined batch data exceeds 16 MiB. Use file output or smaller batches; this request has already executed."
                        if file_export_enabled
                        else "Combined batch data exceeds 16 MiB. Use smaller batches; this request has already executed."
                    )
                    limited = {
                        "error": {
                            "code": "BATCH_RESPONSE_LIMIT",
                            "message": batch_limit_message,
                        },
                        "query": result.structuredContent.get("query", {}),
                    }
                    if "warnings" in result.structuredContent:
                        limited["warnings"] = result.structuredContent["warnings"]
                    result = service.result(limited, True)
                    encoded_bytes = len(service.redactor.encode(result.structuredContent))
                response_bytes += encoded_bytes
                return {
                    "index": index,
                    "is_error": result.isError,
                    "result": result.structuredContent,
                }

        return service.result(
            {
                "results": await asyncio.gather(
                    *(item(index, request) for index, request in enumerate(requests))
                )
            }
        )

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({"status": "ok"})

    return mcp


def create_app(service: Service, port: int = DEFAULT_PORT, allowed_hosts_raw: str | None = None):
    mcp = create_mcp(service, port=port, allowed_hosts_raw=allowed_hosts_raw)
    return SanitisedHTTP(
        mcp.streamable_http_app(),
        service.redactor,
        max_bytes=None,
        add_structured_tool_error=True,
    )


def create_vault_client(redactor: Redactor) -> VaultClient:
    name = f"{ENV_PREFIX}_ADMIN_URL"
    url = parse_admin_url(os.environ.get(name, ""), name=name)
    return VaultClient(url, read_key(f"{ENV_PREFIX}_SHARED_SECRET", redactor), SERVICE)


def report_startup_profiles(profiles: Profiles) -> None:
    """Report the first pull without preventing startup; later requests pull again."""
    try:
        available, warnings = profiles.load()
    except ServiceError as error:
        logger.error("Accounts are unavailable: %s", error)
        return
    logger.info("profiles=%d", len(available))
    for warning in warnings:
        logger.warning("%s: %s", warning["code"], warning["message"])


def main():
    redactor = Redactor()
    configure_logging(redactor)
    try:
        port = parse_port()
        settings = Settings.from_env()
        profiles = Profiles(redactor, create_vault_client(redactor))
        report_startup_profiles(profiles)
        service = Service(settings, profiles, redactor)
        uvicorn.run(
            create_app(service, port=port),
            host="0.0.0.0",
            port=port,
            log_config=None,
            access_log=False,
        )
    except SettingError as error:
        logger.error("AWS MCP startup failed: %s", error)
        raise SystemExit(1) from None
    except Exception:
        logger.error(
            "AWS MCP startup failed; check settings and export-directory ownership when file export is enabled. No private configuration printed."
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
