"""Receiver HTTPS MCP edge. No signing keys or owner operations in this process."""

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

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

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
    fields = {"verify_statement": (), "verify_status": ("sid", "challenge")}
    if role == "rakazo":
        fields.update(request_statement=(), request_revocation=("sid",))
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
    bot_role="rakazo",
    source_access=None,
    single_source_roles=None,
    hostname=None,
    tool_access=None,
    expires_at=None,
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
            and set(auth) in ({"rakazo", "t3"}, {"rakazo", "t3", "grok"})
        )
    require(all(re.fullmatch("[a-f0-9]{64}", v) for v in auth.values()))
    if peers is not None:
        require(set(peers) == set(auth))
        if not multi:
            require(peers["t3"] != peers["rakazo"])
            require(peers.get("grok", peers["rakazo"]) == peers["rakazo"])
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
        require(
            all(tools in ([], ["verify_observation"]) for tools in tool_access.values())
        )
        require(isinstance(expires_at, dict) and expires_at.keys() <= auth.keys())
        require(all(type(t) is int and t > 0 for t in expires_at.values()))
        port = host.rsplit(":", 1)[1]
        host = hostname if port == "443" else f"{hostname}:{port}"
    else:
        require(tool_access is None and expires_at is None)
    clients = {host.encode(): auth}
    if bot is not None:
        require(observations is not None and peers is not None)
        require(re.fullmatch("[a-f0-9]{64}", bot) and bot not in auth.values())
        require(bot_role in auth and (multi or bot_role == "rakazo"))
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

    managers = {
        role: StreamableHTTPSessionManager(
            server(
                view(role), allow_verify=tool_access is None or bool(tool_access[role])
            )
            if observations is not None
            else role_server(pins, role, folder, status),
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
            hosts = values(b"host")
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
