"""API from which MCP services pull accounts, authenticated by the shared secret."""

import asyncio
import logging

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from src.admin.auth import RepeatedWarning
from src.admin.bodies import BodyRejected, read_body
from src.configuration import SERVICE, empty_payload
from src.transfer import (
    PULL_PATH,
    REQUEST_MAX_BYTES,
    InvalidRequest,
    RequestDenied,
    seal_response,
    verify_request,
)
from src.vault import Vault, VaultError

NO_STORE = {"Cache-Control": "no-store"}
logger = logging.getLogger("admin")


async def health(request: Request) -> Response:
    return JSONResponse({"status": "ok"}, headers=NO_STORE)


def pull_route(vault: Vault, secret: bytes) -> Route:
    denied = RepeatedWarning()

    def refuse(status: int, error: str) -> Response:
        return JSONResponse({"error": error}, status_code=status, headers=NO_STORE)

    async def pull(request: Request) -> Response:
        client = request.client.host if request.client else "unknown"
        try:
            body = await read_body(request, REQUEST_MAX_BYTES)
            nonce = verify_request(body, secret, SERVICE)
        except BodyRejected as error:
            return refuse(error.status, "invalid_request")
        except InvalidRequest:
            return refuse(400, "invalid_request")
        except RequestDenied:
            denied.log("action=pull client=%s result=denied", client)
            return refuse(401, "denied")

        def respond() -> bytes:
            payload = vault.read().payload
            return seal_response(
                empty_payload() if payload is None else payload, secret, SERVICE, nonce
            )

        try:
            content = await asyncio.to_thread(respond)
        except VaultError as error:
            logger.error("action=pull result=failed reason=%s", error)
            return refuse(503, "unavailable")
        return Response(content, media_type="application/json", headers=NO_STORE)

    return Route(PULL_PATH, pull, methods=["POST"])
