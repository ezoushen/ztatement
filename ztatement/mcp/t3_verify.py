"""Project-scoped MCP verifier. Only public pins are loaded. No execution tools."""

import asyncio
import json
import sys
import time
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.approval.acceptance import account_only_statement, account_statement
from ztatement.statements import check, digest, require, validate


def public_keys(config):
    signer, source = (
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(config[k]))
        for k in ("signer", "source")
    )
    require(source.public_bytes_raw() != signer.public_bytes_raw())
    return signer, source


def statement_details(config, signer, source, statement, now):
    signed = check(signer, "statement", statement)
    require(set(signed) == {"sid", "source"})
    body = check(source, "source", signed["source"])
    validate(body)
    if config["profile"] == "acceptance":
        account_statement(body)
    elif config["profile"] == "account-only":
        account_only_statement(body)
    require(signed["sid"] == digest(body))
    require(
        all(
            body[k] == config[k]
            for k in ("issuer", "subject", "audience", "conversation")
        )
    )
    require(body["issued"] <= now < body["expires"])
    origin = body["context"]["origin"]
    require(
        origin in ("interactive", "account-only")
        or (config["profile"] == "acceptance" and origin == "api-authorized")
    )
    return signed, body, origin


def build(config, fixture=None):
    signer, source = public_keys(config)
    pending = {}
    server = Server("ztatement")
    fields = {"verify_statement": "statement", "verify_status": "status"}
    descriptions = {
        "verify_statement": "Check pinned signatures and issue a 30s challenge. No authorization.",
        "verify_status": "Check a fresh signed reply. Never grants execution or proves human presence.",
    }

    @server.list_tools()
    async def tools():
        return [
            types.Tool(
                name=name,
                description=descriptions[name],
                inputSchema={
                    "type": "object",
                    "properties": {field: {"type": "object"}},
                    "required": [field],
                    "additionalProperties": False,
                },
            )
            for name, field in fields.items()
        ]

    def verify(name, arguments):
        nonlocal signer, source, config
        if fixture is not None:
            current = json.loads(fixture.read_text())
            if current != config:
                pending.clear()
                require(
                    current == config | {k: current[k] for k in ("source", "signer")}
                )
                signer, source = public_keys(current)
                config = current
        require(set(arguments) == {fields[name]})
        now = int(time.time())
        for key in list(pending):
            if pending[key][1] <= now:
                del pending[key]
        if name == "verify_statement":
            require(len(pending) < 128)
            signed, body, origin = statement_details(
                config, signer, source, arguments["statement"], now
            )
            challenge = token_hex(32)
            pending[challenge] = (signed["sid"], min(body["expires"], now + 30), origin)
            return {"sid": signed["sid"], "challenge": challenge, "active": None}
        result = check(signer, "status", arguments["status"])
        require(set(result) == {"sid", "challenge", "active"})
        sid, _, origin = pending.pop(result["challenge"])
        require(result["sid"] == sid and result["active"] is True)
        return {"sid": sid, "active": True, "origin": origin}

    @server.call_tool()
    async def call(name, arguments):
        try:
            result = verify(name, arguments)
            result.update(
                executionGranted=False,
                humanPresenceProved=False,
                profile=config["profile"],
            )
            return [
                types.TextContent(type="text", text=json.dumps(result, sort_keys=True))
            ]
        except Exception:  # noqa: BLE001 - redact all protocol errors at the MCP boundary
            return types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text="DENIED")]
            )

    return server


async def main():
    path = Path(sys.argv[1])
    config = json.loads(path.read_text())
    require(config["profile"] == "synthetic")
    server = build(config, path)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
