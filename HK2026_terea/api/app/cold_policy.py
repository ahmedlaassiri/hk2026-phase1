"""MinIO access-management callback and bootstrap for the private data network."""
import asyncio
import logging
import os

import orjson

from . import init_storage
from .worm import permitted

LOGGER = logging.getLogger(__name__)
MAX_INPUT = 65536
ALLOW = b'{"result":true}'
DENY = b'{"result":false}'


class ColdPolicy:
    def __init__(self):
        self.owner = os.environ["HK_MINIO_ROOT_USER"]
        self.ready = False

    async def initialize(self):
        try:
            await asyncio.to_thread(init_storage.main)
            self.ready = True
        except (Exception, SystemExit) as exc:
            LOGGER.error("Storage initialization failed (%s)", type(exc).__name__)
            # Let the container restart and retry initialization.
            os._exit(1)

    async def lifespan(self, receive, send):
        await receive()
        task = asyncio.create_task(self.initialize())
        await send({"type": "lifespan.startup.complete"})
        try:
            await receive()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await send({"type": "lifespan.shutdown.complete"})

    async def authorize(self, receive):
        # The callback may contain signed authorization headers. Never log its body.
        body = bytearray()
        while True:
            event = await receive()
            if event["type"] != "http.request" or len(body) + len(event["body"]) > MAX_INPUT:
                return DENY
            body.extend(event["body"])
            if not event.get("more_body"):
                break
        if not body:  # MinIO connectivity probe
            return DENY
        try:
            args = orjson.loads(body)["input"]
            return ALLOW if permitted(args, self.owner, not self.ready) else DENY
        except (KeyError, TypeError, ValueError):
            return DENY

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.lifespan(receive, send)
        if scope["type"] != "http":
            return
        if scope["method"] == "POST" and scope["path"] == "/authorize":
            status, body = 200, await self.authorize(receive)
        elif scope["method"] == "GET" and scope["path"] == "/ready":
            status, body = (200 if self.ready else 503), b"{}"
        else:
            status, body = 404, DENY
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


app = ColdPolicy()
