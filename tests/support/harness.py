"""Local synthetic transport. Pins are generated from disposable fixture keys."""

import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def invoke(client, name, deny=False, **args):
    result = await client.call_tool(name, args)
    assert result.isError == deny, name
    if not deny:
        return json.loads(result.content[0].text)


def write_pins(config, source, signer, audience):
    pins = {
        "profile": "synthetic",
        "issuer": "lab",
        "subject": "person",
        "audience": audience,
        "conversation": "room",
        "signer": signer.public_key().public_bytes_raw().hex(),
        "source": source.public_key().public_bytes_raw().hex(),
    }
    config.parent.mkdir(exist_ok=True)
    staged = config.with_suffix(".tmp")
    staged.write_text(json.dumps(pins, sort_keys=True))
    staged.replace(config)


@asynccontextmanager
async def verifier(config, source, signer, audience):
    write_pins(config, source, signer, audience)
    async with connect("ztatement/mcp/t3_verify.py", config) as client:
        yield client


@asynccontextmanager
async def connect(script, path):
    args = StdioServerParameters(
        command=sys.executable,
        args=[
            "-IB",
            str(Path(__file__).resolve().parents[2] / script),
            str(path),
        ],
    )
    async with stdio_client(args) as io, ClientSession(*io) as client:
        await client.initialize()
        yield client
