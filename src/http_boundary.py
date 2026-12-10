"""Redact protocol and argument errors at the MCP HTTP boundary."""

import json

DEFAULT_MAX_BYTES = 16 * 1024 * 1024 + 1024 * 1024


def _is_event_stream(headers) -> bool:
    for key, value in headers:
        if key.lower() == b"content-type":
            media_type = value.split(b";", 1)[0].strip().lower()
            if media_type == b"text/event-stream":
                return True
    return False


class SanitisedHTTP:
    """Sanitise framework validation/protocol errors as well as successful tool bodies.

    Buffered responses are redacted in full before headers are sent so Content-Length
    stays accurate. Streaming Server-Sent Events responses (such as standalone
    Streamable HTTP GET streams) forward headers immediately and redact each chunk
    in place so clients waiting on SSE headers never stall.
    """

    def __init__(
        self,
        app,
        redactor,
        *,
        max_bytes: int | None = DEFAULT_MAX_BYTES,
        add_structured_tool_error: bool = False,
    ):
        self.app = app
        self.redactor = redactor
        self.max_bytes = max_bytes
        self.add_structured_tool_error = add_structured_tool_error

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = None
        streaming = False
        body = bytearray()

        async def safe_send(message):
            nonlocal start, streaming
            if message["type"] == "http.response.start":
                if _is_event_stream(message.get("headers", ())):
                    streaming = True
                    await send(message)
                else:
                    start = message
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if streaming:
                    safe_chunk = (
                        self.redactor.text(chunk.decode("utf-8", errors="replace")).encode()
                        if chunk
                        else b""
                    )
                    await send(
                        {
                            "type": "http.response.body",
                            "body": safe_chunk,
                            "more_body": message.get("more_body", False),
                        }
                    )
                    return
                body.extend(chunk)
                if self.max_bytes is not None and len(body) > self.max_bytes:
                    raise ValueError("MCP protocol response exceeded its byte budget")
                if not message.get("more_body", False):
                    try:
                        payload = json.loads(body)
                        if (
                            self.add_structured_tool_error
                            and isinstance(payload, dict)
                            and isinstance(payload.get("result"), dict)
                        ):
                            result = payload["result"]
                            if result.get("isError") and "structuredContent" not in result:
                                result["structuredContent"] = {
                                    "error": {
                                        "code": "INVALID_ARGUMENT",
                                        "message": "Tool arguments are invalid; see the sanitised tool error for required fields and types.",
                                    }
                                }
                        safe = self.redactor.encode(payload)
                    except (ValueError, UnicodeError):
                        safe = self.redactor.text(body.decode("utf-8", errors="replace")).encode()
                    start["headers"] = [
                        (key, value)
                        for key, value in start["headers"]
                        if key.lower() != b"content-length"
                    ] + [(b"content-length", str(len(safe)).encode())]
                    await send(start)
                    await send({"type": "http.response.body", "body": safe})
            else:
                await send(message)

        await self.app(scope, receive, safe_send)
