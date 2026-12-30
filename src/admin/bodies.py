"""Bounded request bodies, read before any parsing."""

import asyncio

from starlette.requests import ClientDisconnect, Request

BODY_TIMEOUT = 30.0


class BodyRejected(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


async def read_body(request: Request, max_bytes: int) -> bytes:
    body = bytearray()
    try:
        async with asyncio.timeout(BODY_TIMEOUT):
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise BodyRejected(413, "Request is too large.")
    except TimeoutError:
        raise BodyRejected(408, "Request took too long.") from None
    except ClientDisconnect:
        raise BodyRejected(400, "Request was interrupted.") from None
    return bytes(body)
