from starlette.responses import JSONResponse


class RequestBodyLimitMiddleware:
    """Bound request bodies before multipart parsing can spool unbounded files."""

    def __init__(self, app, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        content_length = next(
            (value for name, value in scope.get("headers", []) if name.lower() == b"content-length"),
            None,
        )
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    await JSONResponse({"detail": "Request body exceeds the size limit"}, status_code=413)(
                        scope, receive, send
                    )
                    return
            except ValueError:
                await JSONResponse({"detail": "Invalid content length"}, status_code=400)(scope, receive, send)
                return

        consumed = 0
        oversized = False
        response_started = False

        async def limited_receive():
            nonlocal consumed, oversized
            message = await receive()
            if message["type"] == "http.request":
                consumed += len(message.get("body", b""))
                if consumed > self.max_bytes:
                    oversized = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        async def limited_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start" and not oversized:
                response_started = True
            if not oversized:
                await send(message)

        await self.app(scope, limited_receive, limited_send)
        if oversized and not response_started:
            await JSONResponse({"detail": "Request body exceeds the size limit"}, status_code=413)(
                scope, receive, send
            )
