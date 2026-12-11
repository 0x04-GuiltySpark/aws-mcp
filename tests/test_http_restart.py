import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from tests.conftest import SOURCE_SECRET

# Allow for QEMU overhead when building and testing ARM64 images on AMD64 runners.
STARTUP_TIMEOUT = 90.0
SHUTDOWN_TIMEOUT = 30.0
SSE_HEADER_TIMEOUT = 20.0


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


async def wait_ready(process, port, log_path: Path | None = None):
    deadline = time.monotonic() + STARTUP_TIMEOUT
    async with httpx.AsyncClient(trust_env=False) as client:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                details = log_path.read_text() if log_path and log_path.exists() else ""
                raise AssertionError(
                    f"Fixture service exited before becoming ready (code={process.returncode}): {details}"
                )
            try:
                response = await client.get(f"http://127.0.0.1:{port}/health")
                if response.status_code == 200:
                    return
            except httpx.TransportError:
                pass
            await asyncio.sleep(0.05)
    details = log_path.read_text() if log_path and log_path.exists() else ""
    raise AssertionError(
        f"Fixture service did not become ready within {STARTUP_TIMEOUT}s: {details}"
    )


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=SHUTDOWN_TIMEOUT)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=SHUTDOWN_TIMEOUT)


async def test_same_mcp_client_reconnects_after_actual_service_restart(profile_files, tmp_path):
    exports = tmp_path / "exports"
    exports.mkdir(mode=0o700)
    port = _free_port()
    project = Path(__file__).resolve().parents[1]
    log_path = tmp_path / "service.log"
    process = None
    with log_path.open("wb") as logs:

        def start():
            return subprocess.Popen(
                [
                    sys.executable,
                    "tests/http_service.py",
                    str(profile_files),
                    str(exports),
                    str(port),
                ],
                cwd=project,
                env=os.environ | {"PYTHONPATH": str(project)},
                stdout=logs,
                stderr=logs,
            )

        try:
            process = start()
            await wait_ready(process, port, log_path)
            async with (
                streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (
                    reader,
                    writer,
                    get_session_id,
                ),
                ClientSession(reader, writer) as client,
            ):
                await client.initialize()
                assert get_session_id() is None
                tools = await client.list_tools()
                assert len(tools.tools) == 10
                missing = await client.call_tool(
                    "aws_call", {"request": {"service": "s3", "operation": "ListBuckets"}}
                )
                assert missing.isError
                assert missing.structuredContent["error"]["code"] == "INVALID_ARGUMENT"
                result = await client.call_tool("aws_open_session", {"profile": "first"})
                old_session = result.structuredContent["session_id"]
                # Exercise framework validation errors through the sanitising HTTP boundary.
                invalid = await client.call_tool(
                    "aws_call",
                    {
                        "request": {
                            "session_id": old_session,
                            "service": "s3",
                            "operation": "ListBuckets",
                            "max_results": SOURCE_SECRET,
                        }
                    },
                )
                assert invalid.isError and SOURCE_SECRET not in invalid.model_dump_json()
                stop(process)
                process = start()
                await wait_ready(process, port, log_path)
                # Reuse the original SDK transport and MCP client, without reinitialisation.
                expired = await client.call_tool("aws_session_info", {"session_id": old_session})
                assert expired.isError
                assert expired.structuredContent["error"]["code"] == "SESSION_NOT_FOUND"
                reopened = await client.call_tool("aws_open_session", {"profile": "first"})
                assert reopened.structuredContent["session_id"] != old_session
                assert reopened.structuredContent["account"] == "111111111111"
                identity = await client.call_tool(
                    "aws_call",
                    {
                        "request": {
                            "session_id": reopened.structuredContent["session_id"],
                            "service": "sts",
                            "operation": "GetCallerIdentity",
                        }
                    },
                )
                assert not identity.isError
                assert identity.structuredContent["pages"][0]["Account"] == "111111111111"
        finally:
            if process is not None:
                stop(process)
    assert SOURCE_SECRET not in log_path.read_text()


async def test_streamable_http_get_sse_and_notifications_do_not_hang(profile_files, tmp_path):
    exports = tmp_path / "exports"
    exports.mkdir(mode=0o700)
    port = _free_port()
    project = Path(__file__).resolve().parents[1]
    process = subprocess.Popen(
        [
            sys.executable,
            "tests/http_service.py",
            str(profile_files),
            str(exports),
            str(port),
        ],
        cwd=project,
        env=os.environ | {"PYTHONPATH": str(project)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        await wait_ready(process, port)
        url = f"http://127.0.0.1:{port}/mcp"
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False) as client:
            init = await client.post(
                url,
                headers={"Accept": "application/json, text/event-stream"},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"},
                    },
                },
            )
            assert init.status_code == 200
            protocol = init.json()["result"]["protocolVersion"]

            for method in ("notifications/initialized", "notifications/roots/list_changed"):
                note = await client.post(
                    url,
                    headers={
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": protocol,
                    },
                    json={"jsonrpc": "2.0", "method": method, "params": {}},
                )
                assert note.status_code == 202

            # Clients such as Antigravity open a standalone GET SSE stream during connect.
            async with (
                asyncio.timeout(SSE_HEADER_TIMEOUT),
                client.stream(
                    "GET",
                    url,
                    headers={
                        "Accept": "text/event-stream",
                        "MCP-Protocol-Version": protocol,
                    },
                ) as stream,
            ):
                assert stream.status_code == 200
                assert stream.headers.get("content-type", "").startswith("text/event-stream")
    finally:
        stop(process)
