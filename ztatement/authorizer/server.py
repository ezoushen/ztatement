"""HTTPS MCP edge of the authorizer. Each bearer token maps to one role and only that role's tools.

zloop: open, decision. ZoZo: card, posted, submit. The process holds the relay client identity for
source proofs and the signer socket; it holds no source, signer or owner key.
"""

import inspect
import json
import os
import re
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from hashlib import sha256
from pathlib import Path
from secrets import compare_digest

import uvicorn
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.authorizer.service import FIELDS, ID, Authorizer
from ztatement.mcp.central import signer_call
from ztatement.mcp.project_verify import project_pins
from ztatement.source.source_relay import exchange
from ztatement.statements import require

VERIFIER = Path(__file__).resolve().parents[1] / "mcp/project_verify.py"
TEXT = {"type": "string", "maxLength": 256}
REQUEST = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
MESSAGE = {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,192}$"}
TOOLS = {
    "zloop": {
        "open": (
            "Register one authorization request. Returns its id and the expiry.",
            {**{k: TEXT for k in FIELDS}, "ttl": {"type": "integer", "minimum": 1}},
        ),
        "decision": (
            "Take the decision for the exact request. Approved is returned once.",
            {"request": REQUEST, **{k: TEXT for k in FIELDS}},
        ),
    },
    "zozo": {
        "card": ("Get the card text to post in Rakazo.", {"request": REQUEST}),
        "posted": (
            "Report the posted card's Rakazo message id and createdAt.",
            {"request": REQUEST, "message": MESSAGE, "created": {"type": "string"}},
        ),
        "submit": (
            "Name the owner's Rakazo reply to the card. Grants nothing by itself.",
            {"request": REQUEST, "reply": MESSAGE},
        ),
    },
}


class Chain:
    """Production hops: mTLS source relay, socket-activated signer, pinned verifier subprocess."""

    def __init__(self, relay, signer, pins):
        self.relay, self.signer, self.pins = relay, signer, pins

    async def proofs(self, card, reply):
        result = await exchange(
            self.relay, {"op": "proofs", "parent": card, "reply": reply}
        )
        require(type(result) is dict and set(result) == {"source"})
        return result["source"]

    async def sign(self, proof):
        return await signer_call(self.signer, "sign", {"proof": {"source": proof}})

    async def status(self, sid, challenge):
        return await signer_call(
            self.signer, "status", {"sid": sid, "challenge": challenge}
        )

    @asynccontextmanager
    async def verifier(self):
        params = StdioServerParameters(
            command=sys.executable, args=["-IB", str(VERIFIER), str(self.pins)]
        )
        async with (
            stdio_client(params) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()

            async def verify(name, **arguments):
                result = await session.call_tool(name, arguments)
                require(not result.isError)
                out = json.loads(result.content[0].text)
                require(out["executionGranted"] is False)
                return out

            yield verify


def role_server(authorizer, tools):
    server = Server("authorizer")

    @server.list_tools()
    async def listed():
        return [
            types.Tool(
                name=name,
                description=description,
                inputSchema={
                    "type": "object",
                    "properties": properties,
                    "required": list(properties),
                    "additionalProperties": False,
                },
            )
            for name, (description, properties) in tools.items()
        ]

    @server.call_tool()
    async def call(name, arguments):
        try:
            require(name in tools and set(arguments) == set(tools[name][1]))
            out = getattr(authorizer, name)(**arguments)
            if inspect.isawaitable(out):
                out = await out
            return [
                types.TextContent(type="text", text=json.dumps(out, ensure_ascii=False))
            ]
        except Exception:  # noqa: BLE001 - no request, message or host details at this boundary
            return types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text="DENIED")]
            )

    return server


def build(authorizer, host, auth, peers=None):
    require(set(auth) == set(TOOLS) and len(set(auth.values())) == len(auth))
    require(all(re.fullmatch("[a-f0-9]{64}", v) for v in auth.values()))
    require(peers is None or set(peers) == set(auth))
    managers = {
        role: StreamableHTTPSessionManager(
            role_server(authorizer, TOOLS[role]),
            stateless=True,
            json_response=True,
            max_request_body_size=16384,
        )
        for role in auth
    }

    @asynccontextmanager
    async def lifespan(app):
        async with AsyncExitStack() as stack:
            for manager in managers.values():
                await stack.enter_async_context(manager.run())
            yield

    class Endpoint:
        async def __call__(self, scope, receive, send):
            headers = scope["headers"]

            def values(name):
                return [v for k, v in headers if k == name]

            tokens = values(b"authorization")
            if (
                scope["scheme"] == "https"
                and values(b"host") == [host.encode()]
                and not values(b"origin")
                and len(tokens) == 1
                and re.fullmatch(rb"Bearer [0-9a-f]{64}", tokens[0])
            ):
                fingerprint = sha256(tokens[0][7:]).hexdigest()
                for role, expected in auth.items():
                    if compare_digest(expected, fingerprint):
                        if peers is not None and (
                            not scope.get("client") or scope["client"][0] != peers[role]
                        ):
                            break
                        return await managers[role].handle_request(scope, receive, send)
            await Response(status_code=401)(scope, receive, send)

    return Starlette(
        routes=[Route("/mcp", Endpoint(), methods=["POST", "GET", "DELETE"])],
        lifespan=lifespan,
    )


def load(path):
    config = json.loads(path.read_bytes())
    keys = {
        "host",
        "bind",
        "port",
        "cert",
        "key",
        "auth",
        "state",
        "verifier",
        "bot",
        "signer",
        "relay",
    }
    require(keys <= set(config) <= keys | {"peers"})
    verifier = Path(config["verifier"])
    pins = project_pins(verifier)
    require(pins["profile"] == "account-only")
    require(isinstance(config["bot"], str) and re.fullmatch(ID, config["bot"]))
    paths = [Path(config[k]) for k in ("state", "signer", "cert", "key")] + [verifier]
    require(all(p.is_absolute() for p in paths))
    relay = config["relay"]
    require(set(relay) == {"host", "port", "ca", "cert", "key", "peer"})
    require(re.fullmatch("[0-9a-f]{64}", relay["peer"]))
    scope = {k: pins[k] for k in ("issuer", "conversation", "audience")}
    authorizer = Authorizer(
        Path(config["state"]),
        scope | {"bot": config["bot"]},
        Chain(relay, config["signer"], verifier),
    )
    app = build(authorizer, config["host"], config["auth"], config.get("peers"))
    return config, app


if __name__ == "__main__":
    os.umask(0o077)
    config, app = load(Path(sys.argv[1]))
    uvicorn.run(
        app,
        host=config["bind"],
        port=config["port"],
        ssl_certfile=config["cert"],
        ssl_keyfile=config["key"],
        access_log=False,
        proxy_headers=False,
        ws="none",
    )
