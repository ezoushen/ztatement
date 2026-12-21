"""Receiver HTTPS MCP edge: the one MCP front. No signing keys or owner operations in this process.

Each bearer token resolves to one role, and the role's tool list decides what that connection lists and
calls. verify_observation runs here. A card pair (open and decision, or card and submit) runs in the card
authorizer, reached over its local socket; this process never holds the authorizer's webhook key, relay
identity or signer socket.
"""

import asyncio
import json
import os
import re
import sys
import time
from contextlib import AsyncExitStack, asynccontextmanager
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import Path
from secrets import compare_digest, token_hex

import httpx
import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.source.config import roles
from ztatement.mcp.project_verify import project_pins
from ztatement.mcp.t3_verify import public_keys, statement_details
from ztatement.statements import check, require


async def signer_call(path, name, arguments):
    """One local MCP exchange per socket-activated process."""
    require(name in ("status", "sign", "revoke"))
    async with asyncio.timeout(10):
        reader, writer = await asyncio.open_unix_connection(path, limit=1048576)
        try:

            async def rpc(method, params, number=None):
                packet = {"jsonrpc": "2.0", "method": method, "params": params}
                if number is not None:
                    packet["id"] = number
                writer.write(json.dumps(packet, ensure_ascii=False).encode() + b"\n")
                await writer.drain()
                if number is not None:
                    reply = json.loads(await reader.readline())
                    require(reply["id"] == number and reply["jsonrpc"] == "2.0")
                    return reply["result"]

            await rpc(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "ztatement-local", "version": "1"},
                },
                1,
            )
            await rpc("notifications/initialized", {})
            result = await rpc("tools/call", {"name": name, "arguments": arguments}, 2)
            require(not result.get("isError"))
            return json.loads(result["content"][0]["text"])
        finally:
            writer.close()
            await writer.wait_closed()


def role_server(pins, role, folder, status):
    server = Server("ztatement")
    signer, source = public_keys(pins)
    pending = {}
    capabilities = roles.capabilities(role)
    fields = {
        name: args for name, args in (
            ("verify_statement", ()), ("verify_status", ("sid", "challenge")),
            ("request_statement", ()), ("request_revocation", ("sid",)),
        ) if name in capabilities
    }
    descriptions = {
        "verify_statement": "Check the single published statement. Use verify_status for the final result.",
        "verify_status": "Check a fresh challenge. An active statement never grants execution.",
        "request_statement": "Request independent owner review of the pinned reply. No signing authority.",
        "request_revocation": "Request owner review of revocation. Does not revoke.",
    }

    @server.list_tools()
    async def tools():
        return [
            types.Tool(
                name=k,
                description=descriptions[k],
                inputSchema={
                    "type": "object",
                    "properties": {
                        n: {"type": "string", "pattern": "^[0-9a-f]{64}$"}
                        for n in names
                    },
                    "required": list(names),
                    "additionalProperties": False,
                },
            )
            for k, names in fields.items()
        ]

    async def execute(name, args):
        require(name in fields and set(args) == set(fields[name]))
        now = int(time.time())
        published = folder / "statement.json"
        if name.startswith("request_"):
            op = "approve" if name == "request_statement" else "revoke"
            if op == "approve":
                require(not published.exists())
            else:
                signed = check(signer, "statement", json.loads(published.read_bytes()))
                require(signed["sid"] == args["sid"])
            marker = folder / "requests" / (op + ".request")
            try:
                with marker.open("x") as f:
                    f.write(json.dumps(args))
                    os.fchmod(f.fileno(), 0o640)
            except FileExistsError:
                require(json.loads(marker.read_bytes()) == args)
            return {"state": "pending"}
        for challenge in list(pending):
            if pending[challenge][1] <= now:
                del pending[challenge]
        if name == "verify_statement":
            require(len(pending) < 128)
            signed, body, origin = statement_details(
                pins, signer, source, json.loads(published.read_bytes()), now
            )
            challenge = token_hex(32)
            pending[challenge] = (signed["sid"], min(now + 30, body["expires"]), origin)
            return {"sid": signed["sid"], "challenge": challenge, "active": None}
        sid, deadline, origin = pending.pop(args["challenge"])
        require(sid == args["sid"])
        result = check(signer, "status", await status(args))
        require(
            result == args | {"active": True}
            and result["active"] is True
            and time.time() < deadline
        )
        return {"sid": sid, "active": True, "origin": origin}

    @server.call_tool()
    async def call(name, arguments):
        try:
            out = await execute(name, arguments)
            out.update(
                executionGranted=False,
                humanPresenceProved=False,
                profile=pins["profile"],
            )
            return [types.TextContent(type="text", text=json.dumps(out))]
        except Exception:  # noqa: BLE001 - no host or message details at this boundary
            return types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text="DENIED")]
            )

    return server


VERIFY = "verify_observation"
# The authorizer's two roles and the pair of tools each one serves.
CARD_SIDES = roles.card_sides


def card_side(tools):
    """The authorizer role a toolAccess list grants, or None. A list is empty, verify_observation, one card
    pair, or verify_observation and one card pair."""
    require(
        isinstance(tools, list)
        and all(isinstance(t, str) for t in tools)
        and len(set(tools)) == len(tools)
    )
    card = set(tools) - {VERIFY}
    if not card:
        return None
    sides = [side for side, pair in CARD_SIDES.items() if card == set(pair)]
    require(len(sides) == 1)
    return sides[0]


class CardBackend:
    """One role's view of the authorizer: MCP JSON-RPC over its local socket, naming the backend role."""

    def __init__(self, path, side):
        self.path, self.side = path, side
        # The authorizer's own wording when it cannot answer, and for a tool outside the role's pair:
        # zloop reads codes, the card bot DENIED.
        self.failure = "unavailable" if side == roles.requester else "DENIED"
        self.refusal = "invalid_arguments" if side == roles.requester else "DENIED"

    async def rpc(self, method, params):
        packet = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        headers = {
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-06-18",
            "Ztatement-Role": self.side,
        }
        transport = httpx.AsyncHTTPTransport(uds=self.path)
        async with httpx.AsyncClient(
            transport=transport, timeout=60, trust_env=False
        ) as http:
            response = await http.post(
                "http://authorizer/mcp", json=packet, headers=headers
            )
        require(response.status_code == 200 and len(response.content) <= 1048576)
        reply = response.json()
        require(reply.get("id") == 1 and "result" in reply)
        return reply["result"]

    async def tools(self):
        listed = await self.rpc("tools/list", {})
        pair = CARD_SIDES[self.side]
        return [
            types.Tool.model_validate(t) for t in listed["tools"] if t["name"] in pair
        ]

    async def call(self, name, arguments):
        result = await self.rpc("tools/call", {"name": name, "arguments": arguments})
        return types.CallToolResult.model_validate(result)


def card_server(local, backend, allow_verify):
    """A role's tools: the local server's, then the authorizer's pair for the role's card side.

    verify_observation goes to the local server, with its own checks, when the role holds it. The
    role's pair goes to the backend role, which checks its own arguments. Any other name is refused
    here as the backend role would refuse it (`invalid_arguments` for zloop, DENIED for the card bot),
    whether or not the authorizer is up. If the authorizer is down, its tools are not listed and calls
    to them fail as the authorizer's own failures read: `unavailable` for zloop, DENIED for the card bot.
    """
    server = Server("ztatement")
    listed = local.request_handlers[types.ListToolsRequest]
    called = local.request_handlers[types.CallToolRequest]
    pair = CARD_SIDES[backend.side]

    @server.list_tools()
    async def tools():
        own = list((await listed(None)).root.tools)
        try:
            return own + await backend.tools()
        except Exception:  # noqa: BLE001 - the authorizer is unavailable; list only local tools
            return own

    # The backend checks its own arguments, so its refusal codes reach the client unchanged.
    @server.call_tool(validate_input=False)
    async def call(name, arguments):
        if allow_verify and name == VERIFY:
            params = types.CallToolRequestParams(name=name, arguments=arguments)
            request = types.CallToolRequest(method="tools/call", params=params)
            return (await called(request)).root
        if name not in pair:
            text = types.TextContent(type="text", text=backend.refusal)
            return types.CallToolResult(isError=True, content=[text])
        try:
            return await backend.call(name, arguments)
        except Exception:  # noqa: BLE001 - no backend details at this boundary
            text = types.TextContent(type="text", text=backend.failure)
            return types.CallToolResult(isError=True, content=[text])

    return server


def valid_hostname(name):
    return (
        isinstance(name, str)
        and len(name) <= 253
        and re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", name
        )
    )


def build(
    pins,
    host,
    auth,
    folder,
    status,
    *,
    observations=None,
    peers=None,
    bot=None,
    bot_host=None,
    bot_role=roles.publisher,
    source_access=None,
    single_source_roles=None,
    hostname=None,
    tool_access=None,
    expires_at=None,
    card_backend=None,
    claim_sources=(),
    rotation_dir=None,
):
    if observations is not None:
        from ztatement.runtime.observations import server
    multi = observations is not None and "sources" in observations
    require(bool(auth) and len(set(auth.values())) == len(auth))
    if multi:
        require(
            peers is not None
            and isinstance(source_access, dict)
            and set(source_access) == set(auth)
        )
        if single_source_roles is not None:
            require(
                isinstance(single_source_roles, list)
                and all(
                    isinstance(role, str)
                    and role in auth
                    and isinstance(source_access[role], list)
                    and len(source_access[role]) == 1
                    for role in single_source_roles
                )
            )
        for names in source_access.values():
            require(
                isinstance(names, list)
                and names
                and set(names) <= observations["sources"].keys()
            )
    else:
        require(
            single_source_roles is None
            and source_access is None
            and set(auth) in ({roles.publisher, roles.client}, {roles.publisher, roles.client, roles.guest})
        )
    require(all(re.fullmatch("[a-f0-9]{64}", v) for v in auth.values()))
    if peers is not None:
        require(set(peers) == set(auth))
        if not multi:
            require(peers[roles.client] != peers[roles.publisher])
            require(peers.get(roles.guest, peers[roles.publisher]) == peers[roles.publisher])
        local = ip_address(host.rsplit(":", 1)[0])
        networks = ["127.0.0.0/8"] if local.is_loopback else ["100.64.0.0/10"]
        addresses = list(peers.values())
        if multi:
            addresses.extend(s["address"] for s in observations["sources"].values())
            if not local.is_loopback:
                networks.extend(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
        require(
            all(
                isinstance(addr, str)
                and any(ip_address(addr) in ip_network(n) for n in networks)
                for addr in [str(local), *addresses]
            )
        )
    if hostname is not None:
        require(multi and valid_hostname(hostname) and bot is None and bot_host is None)
        require(isinstance(tool_access, dict) and set(tool_access) == set(auth))
        sides = {role: card_side(tools) for role, tools in tool_access.items()}
        require((card_backend is not None) == any(sides.values()))
        require(
            card_backend is None
            or (isinstance(card_backend, str) and Path(card_backend).is_absolute())
        )
        require(isinstance(expires_at, dict) and expires_at.keys() <= auth.keys())
        require(all(type(t) is int and t > 0 for t in expires_at.values()))
        port = host.rsplit(":", 1)[1]
        host = hostname if port == "443" else f"{hostname}:{port}"
    else:
        require(tool_access is None and expires_at is None and card_backend is None)
        sides = {}
    clients = {host.encode(): auth}
    if bot is not None:
        require(observations is not None and peers is not None)
        require(re.fullmatch("[a-f0-9]{64}", bot) and bot not in auth.values())
        require(bot_role in auth and (multi or bot_role == roles.publisher))
        require(valid_hostname(bot_host))
        clients[f"{bot_host}:{host.rsplit(':', 1)[1]}".encode()] = {bot_role: bot}

    def view(role):
        if multi:
            if single_source_roles and role in single_source_roles:
                return observations["sources"][source_access[role][0]]
            return {
                "sources": {
                    name: observations["sources"][name] for name in source_access[role]
                }
            }
        return observations

    def role_app(role):
        if observations is None:
            return role_server(pins, role, folder, status)
        allow_verify = tool_access is None or VERIFY in tool_access[role]
        local = server(view(role), allow_verify=allow_verify)
        if sides.get(role) is None:
            return local
        return card_server(local, CardBackend(card_backend, sides[role]), allow_verify)

    # zloop's interface allows POST only: a GET would hold an idle event stream open.
    posts_only = {role for role, side in sides.items() if side == roles.requester}
    managers = {
        role: StreamableHTTPSessionManager(
            role_app(role),
            stateless=True,
            json_response=True,
            max_request_body_size=16384,
        )
        for role in auth
    }

    publishers = {}
    if claim_sources:
        from ztatement.runtime.delivery import MAX_BYTES
        from ztatement.runtime.messages import claim_server

        require(hostname is not None)
        for source in claim_sources:
            publishers[source["peer"], source["address"]] = (
                StreamableHTTPSessionManager(
                    claim_server(source, rotation_dir),
                    stateless=True,
                    json_response=True,
                    max_request_body_size=MAX_BYTES + 1024,
                )
            )

    @asynccontextmanager
    async def lifespan(app):
        async with AsyncExitStack() as stack:
            for manager in (*managers.values(), *publishers.values()):
                await stack.enter_async_context(manager.run())
            yield

    class Endpoint:
        async def __call__(self, scope, receive, send):
            headers = scope["headers"]

            def values(name):
                return [v for k, v in headers if k == name]

            tokens = values(b"authorization")
            hosts = values(b"host")
            pin = scope.get("state", {}).get("source_pin")
            if publishers and pin:
                client = scope.get("client")
                publisher = client and publishers.get((pin, client[0]))
                if (
                    publisher
                    and scope["scheme"] == "https"
                    and hosts == [host.encode()]
                    and scope["method"] == "POST"
                    and not scope["query_string"]
                    and not tokens
                    and not values(b"origin")
                ):
                    return await publisher.handle_request(scope, receive, send)
                return await Response(status_code=403)(scope, receive, send)
            if (
                scope["scheme"] == "https"
                and len(hosts) == 1
                and not values(b"origin")
                and len(tokens) == 1
                and re.fullmatch(rb"Bearer [0-9a-f]{64}", tokens[0])
            ):
                fingerprint = sha256(tokens[0][7:]).hexdigest()
                for role, expected in clients.get(hosts[0], {}).items():
                    if compare_digest(expected, fingerprint):
                        if (
                            expires_at
                            and role in expires_at
                            and time.time() >= expires_at[role]
                        ):
                            break
                        if peers is not None and (
                            not scope.get("client") or scope["client"][0] != peers[role]
                        ):
                            break
                        if role in posts_only and scope["method"] != "POST":
                            return await Response(status_code=405)(scope, receive, send)
                        return await managers[role].handle_request(scope, receive, send)
            await Response(status_code=401)(scope, receive, send)

    return Starlette(
        routes=[Route("/mcp", Endpoint(), methods=["POST", "GET", "DELETE"])],
        lifespan=lifespan,
    )


if __name__ == "__main__":
    os.umask(0o077)
    config = json.loads(Path(sys.argv[1]).read_bytes())
    if "observations" in config:
        require("key" not in config["observations"])
        app = build(
            None,
            config["host"],
            config["auth"],
            None,
            None,
            observations=config["observations"],
        )
    else:
        pins = project_pins(Path(config["pins"]))

        async def status(args):
            return await signer_call(config["socket"], "status", args)

        app = build(
            pins, config["host"], config["auth"], Path(config["folder"]), status
        )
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
