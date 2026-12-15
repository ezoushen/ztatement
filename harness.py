"""Local synthetic transport. Pins are generated from disposable fixture keys."""

import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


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
    async with connect("t3_verify.py", config) as client:
        yield client


@asynccontextmanager
async def connect(script, path):
    args = StdioServerParameters(
        command=sys.executable,
        args=[
            "-IB",
            str(Path(__file__).resolve().with_name(script)),
            str(path),
        ],
    )
    async with stdio_client(args) as io, ClientSession(*io) as client:
        await client.initialize()
        yield client
