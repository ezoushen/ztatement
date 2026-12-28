"""MCP backend of the authorizer, behind the receiver's HTTPS MCP front. Two roles, each with only its tools.

zloop: open, decision. ZoZo: card, submit. The front authenticates the bearer token, resolves its role from
the receiver's role table and names the backend role in the `ztatement-role` header. This process has no
network listener: it serves the socket systemd passes it, which only root and the front can open.
It holds the relay client identity, the signer socket and the bot webhook key for the card routine;
it holds no source, signer or owner key, and no client token. The wire contract for zloop is
docs/authorizer-interface.md.
"""

import inspect
import json
import os
import re
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.source.config import notifier, roles
from ztatement.authorizer.service import FIELDS, ID, MAX_TTL, Authorizer, Denied
from ztatement.mcp.central import signer_call
from ztatement.mcp.project_verify import project_pins
from ztatement.source.source_relay import exchange
from ztatement.statements import require

# What the card bot may learn about its own request; any other failure reads DENIED.
CARD_REASONS = ("no_card", "no_reply", "expired", "not_open", "card_changed")
# The verifier runs through the launcher so that a release also finds its vendored dependencies.
LAUNCH = Path(__file__).resolve().parents[2] / "ops/card_launch.py"
TEXT = {"type": "string", "minLength": 1, "maxLength": 256}
TARGET = {"type": ["string", "object", "null"]}
REQUEST = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
# Arguments a caller may leave out: an older zloop opens without a question.
OPTIONAL = {"ask"}
SCOPE = {k: TARGET if k == "target" else TEXT for k in FIELDS}
TOOLS = {
    roles.requester: {
        "open": (
            "Register one authorization request, or return the pending one for the same scope. ask is "
            "the plain-language question the owner reads on the card.",
            {
                **SCOPE,
                "ttl": {"type": "integer", "minimum": 1, "maximum": MAX_TTL},
                "ask": TEXT,
            },
        ),
        "decision": (
            "The decision for the exact request and scope. Approved is returned once.",
            {"request": REQUEST, **SCOPE},
        ),
    },
    roles.responder: {
        "card": (
            "Get the exact card text. Ask it with ask_user: question is its first line, detail is the whole "
            "text unchanged, options are 核准 and 拒絕 in that order. Do not also post it.",
            {"request": REQUEST},
        ),
        "submit": (
            "After the owner picks an option or replies to the card, copy its text back. Grants nothing by itself.",
            {"request": REQUEST, "card": {"type": "string", "maxLength": 4096}},
        ),
    },
}


class Chain:
    """Production hops: bot webhook, mTLS source relay, socket-activated signer, pinned verifier."""

    def __init__(self, relay, signer, pins, webhook=None):
        self.relay, self.signer, self.pins = relay, signer, pins
        self.notifier = notifier(webhook)

    async def lookup(self, digest, after, before):
        query = {"op": "card", "digest": digest, "after": after, "before": before}
        result = await exchange(self.relay, query)
        if result in ({"refused": "no_card"}, {"refused": "no_reply"}):
            raise Denied("source refused", result["refused"])
        require(type(result) is dict and set(result) == {"source", "card"})
        require(type(result["card"]) is dict)
        return result

    async def current(self, ref, sid, challenge):
        return await exchange(
            self.relay, {"ref": ref, "sid": sid, "challenge": challenge}
        )

    async def sign(self, proof):
        return await signer_call(self.signer, "sign", {"proof": {"source": proof}})

    async def status(self, sid, challenge):
        return await signer_call(
            self.signer, "status", {"sid": sid, "challenge": challenge}
        )

    @asynccontextmanager
    async def verifier(self):
        params = StdioServerParameters(
            command=sys.executable,
            args=["-IB", str(LAUNCH), "verifier", str(self.pins)],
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


def role_server(authorizer, tools, codes):
    """codes: tell the caller why a call failed (zloop); otherwise only CARD_REASONS are named."""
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
                    "required": [k for k in properties if k not in OPTIONAL],
                    "additionalProperties": False,
                },
            )
            for name, (description, properties) in tools.items()
        ]

    # The service checks every argument itself, so a schema error reads like any other refusal.
    @server.call_tool(validate_input=False)
    async def call(name, arguments):
        try:
            if name not in tools or not (
                set(tools[name][1]) - OPTIONAL <= set(arguments) <= set(tools[name][1])
            ):
                raise Denied("arguments", "invalid_arguments")
            out = getattr(authorizer, name)(**arguments)
            if inspect.isawaitable(out):
                out = await out
            return [
                types.TextContent(type="text", text=json.dumps(out, ensure_ascii=False))
            ]
        except Exception as error:  # noqa: BLE001 - only a wire code crosses this boundary
            code = "DENIED"
            if codes:
                code = error.code if isinstance(error, Denied) else "unavailable"
            elif isinstance(error, Denied) and error.code in CARD_REASONS:
                code = error.code
            if code == "DENIED":
                # The refusing step for the operator; a Denied reason is fixed text without values.
                step = error if isinstance(error, Denied) else type(error).__name__
                print(f"card bot {name!r} denied: {step}", file=sys.stderr, flush=True)
            return types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text=code)]
            )

    return server


def build(authorizer):
    managers = {
        role: StreamableHTTPSessionManager(
            role_server(authorizer, tools, codes=role == roles.requester),
            stateless=True,
            json_response=True,
            max_request_body_size=16384,
        )
        for role, tools in TOOLS.items()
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

            # The socket admits only root and the front, which has already checked the token and peer.
            roles = values(b"ztatement-role")
            if not values(b"origin") and len(roles) == 1:
                manager = managers.get(roles[0].decode("ascii", "replace"))
                if manager is not None:
                    return await manager.handle_request(scope, receive, send)
            await Response(status_code=401)(scope, receive, send)

    return Starlette(
        # Stateless JSON only: a GET would hold an idle event stream open and a DELETE has no session.
        routes=[Route("/mcp", Endpoint(), methods=["POST"])],
        lifespan=lifespan,
    )


def load(path):
    config = json.loads(path.read_bytes())
    keys = {"state", "verifier", "bot", "signer", "relay", "webhook"}
    require(set(config) == keys)
    verifier = Path(config["verifier"])
    pins = project_pins(verifier)
    require(pins["profile"] == "account-only")
    require(isinstance(config["bot"], str) and re.fullmatch(ID, config["bot"]))
    paths = [Path(config[k]) for k in ("state", "signer")] + [verifier]
    require(all(p.is_absolute() for p in paths))
    relay = config["relay"]
    require(set(relay) == {"host", "port", "ca", "cert", "key", "peer"})
    require(re.fullmatch("[0-9a-f]{64}", relay["peer"]))
    webhook = config["webhook"]
    require({"url", "secret"} <= set(webhook) <= {"url", "secret", "ca"})
    require(
        webhook["url"].startswith("https://") and Path(webhook["secret"]).is_absolute()
    )
    scope = {k: pins[k] for k in ("issuer", "conversation", "audience")}
    keys = {
        k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(pins[k]))
        for k in ("source", "signer")
    }
    authorizer = Authorizer(
        Path(config["state"]),
        scope | {"bot": config["bot"]},
        keys,
        Chain(relay, config["signer"], verifier, webhook),
    )
    app = build(authorizer)
    return config, app


if __name__ == "__main__":
    os.umask(0o077)
    config, app = load(Path(sys.argv[1]))
    # systemd passes ztatement-card-authorizer.socket as the only descriptor, number 3.
    require(os.environ.get("LISTEN_PID") == str(os.getpid()))
    require(os.environ.get("LISTEN_FDS") == "1")
    uvicorn.run(app, fd=3, access_log=False, proxy_headers=False, ws="none")
