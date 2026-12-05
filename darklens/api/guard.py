"""Small protections that apply to every request: a body size limit, safe response headers, and who the caller is."""
from __future__ import annotations

import json

# The largest real request is 20,000 characters of text for /api/analyse. Even fully escaped as \uXXXX pairs that is
# under 256 KB. Without a limit a single huge body is read into memory before anything checks it.
MAX_BODY_BYTES = 512 * 1024

SECURITY_HEADERS = ((b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"))


class _TooLarge(Exception):
    pass


class GuardMiddleware:
    def __init__(self, app, max_body: int = MAX_BODY_BYTES):
        self.app = app
        self.max_body = max_body

    async def _refuse(self, send):
        body = json.dumps({"detail": "That request is too large."}).encode()
        await send({"type": "http.response.start", "status": 413, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *SECURITY_HEADERS]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        declared = dict(scope.get("headers", [])).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > self.max_body:
            return await self._refuse(send)

        # A chunked upload declares no length, so the bytes are counted as they arrive, before the app sees any.
        messages, size = [], 0
        if scope["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            while True:
                message = await receive()
                messages.append(message)
                size += len(message.get("body", b""))
                if size > self.max_body:
                    return await self._refuse(send)
                if message["type"] != "http.request" or not message.get("more_body"):
                    break

        async def replay():
            return messages.pop(0) if messages else await receive()

        async def with_headers(message):
            if message["type"] == "http.response.start":
                present = {k.lower() for k, _ in message.get("headers", [])}
                message["headers"] = list(message.get("headers", [])) + [h for h in SECURITY_HEADERS if h[0] not in present]
            await send(message)

        await self.app(scope, replay, with_headers)


def forwarded_ip(headers: dict[str, str]) -> str:
    """The caller's address as reported by a proxy, or "". Only meaningful behind a proxy (TRUST_PROXY=1).

    Cloudflare, which fronts Render, writes CF-Connecting-IP itself and replaces anything the caller sent, so it is
    preferred. The first X-Forwarded-For entry is whatever the caller typed, which let a script dodge the rate limit
    by changing it on every request.
    """
    for name in ("cf-connecting-ip", "x-forwarded-for"):
        first = headers.get(name, "").split(",")[0].strip()
        if first:
            return first[:64]
    return ""
