"""HTTPS intake on the MCP socket. Bind each upload to the TLS connection."""

import asyncio
import json
import time
from hashlib import sha256

from starlette.responses import Response
from uvicorn.protocols.http.h11_impl import H11Protocol

from ztatement.runtime.delivery import MAX_BYTES, accept
from ztatement.statements import digest


class PeerProtocol(H11Protocol):
    def connection_made(self, transport):
        super().connection_made(transport)
        tls = transport.get_extra_info("ssl_object")
        cert = tls.getpeercert(binary_form=True)
        # Uvicorn shares lifespan state across connections. Keep peer data local.
        self.app_state = self.app_state | {
            "source_pin": sha256(cert).hexdigest()
            if cert and tls.version() == "TLSv1.3"
            else None
        }


def intake(store, endpoint, rotation_dir=None):
    sources = {
        s["peer"]: s
        for s in store["sources"].values()
        if s["collector"] not in endpoint.get("claimSources", [])
    }
    host = endpoint["hostname"]
    if endpoint["port"] != 443:
        host += f":{endpoint['port']}"
    lock = asyncio.Lock()

    async def messages(request):
        target = sources.get(request.state.source_pin)
        if (
            not target
            or not request.client
            or request.client.host != target["address"]
            or request.headers.getlist("host") != [host]
            or "origin" in request.headers
            or "authorization" in request.headers
            or request.url.query
        ):
            return Response(status_code=403)
        if request.headers.getlist("content-type") != ["application/json"]:
            return Response(status_code=415)
        try:
            async with asyncio.timeout(20):
                data = bytearray()
                async for chunk in request.stream():
                    if len(data) + len(chunk) > MAX_BYTES:
                        return Response(status_code=413)
                    data.extend(chunk)
                envelope = json.loads(data)
                async with lock:
                    now = int(time.time())
                    await asyncio.to_thread(
                        accept, target, envelope, now, reject_duplicates=True
                    )
                    target["index"].received(envelope["body"], now)
            headers = {}
            if rotation_dir:
                from ztatement.runtime import rotation

                headers = rotation.reply(
                    rotation_dir,
                    request.state.source_pin,
                    request.headers.get(rotation.ACK),
                )
            return Response(digest(envelope), media_type="text/plain", headers=headers)
        except Exception:  # noqa: BLE001 - Reject without disclosing signed data or key details.
            return Response(status_code=400)

    return messages


def claim_server(target, rotation_dir):
    """Only the registered sidecar can publish its own locally signed snapshots."""
    from mcp import types
    from mcp.server.lowlevel import Server

    from ztatement.runtime import rotation
    from ztatement.statements import require

    app = Server("ztatement-claims")
    lock = asyncio.Lock()

    @app.list_tools()
    async def tools():
        return [
            types.Tool(
                name="sign_claim",
                description="Register a sidecar-signed account snapshot. No action authority.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "snapshot": {"type": "object"},
                        "ack": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                    },
                    "required": ["snapshot"],
                    "additionalProperties": False,
                },
            )
        ]

    @app.call_tool()
    async def call(name, arguments):
        try:
            require(name == "sign_claim")
            envelope = arguments["snapshot"]
            require(
                len(json.dumps(envelope, separators=(",", ":")).encode()) <= MAX_BYTES
            )
            async with lock:
                now = int(time.time())
                await asyncio.to_thread(
                    accept, target, envelope, now, reject_duplicates=True
                )
                target["index"].received(envelope["body"], now)
            result = {"digest": digest(envelope)}
            if rotation_dir:
                result.update(
                    rotation.reply(rotation_dir, target["peer"], arguments.get("ack"))
                )
            return [types.TextContent(type="text", text=json.dumps(result))]
        except Exception:  # noqa: BLE001 - no signed inputs in errors
            return types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text="DENIED")]
            )

    return app
