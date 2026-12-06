"""Structured HTTP request evidence. URLs and payloads can contain customer secrets."""
import json
import logging
from time import monotonic
from uuid import uuid4


log = logging.getLogger("uvicorn.error.sagi.http")


class RequestTrace:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request_id = str(uuid4())
        started = monotonic()
        status = 500

        async def traced_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [(k, v) for k, v in message["headers"] if k.lower() != b"x-request-id"]
                message = {**message, "headers": [*headers, (b"x-request-id", request_id.encode("ascii"))]}
            await send(message)

        try:
            await self.app(scope, receive, traced_send)
        finally:
            log.info(json.dumps({
                "event": "http_request", "request_id": request_id, "status": status,
                "route": getattr(scope.get("route"), "path", None),
                "duration_ms": round((monotonic() - started) * 1000),
            }, separators=(",", ":")))
