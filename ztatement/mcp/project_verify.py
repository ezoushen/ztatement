"""Pinned verifier for the dedicated T3 acceptance project."""

import asyncio
import json
import sys
from pathlib import Path

from mcp.server.stdio import stdio_server

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.approval.acceptance import validate_pins
from ztatement.mcp.t3_verify import build
from ztatement.statements import require


def project_pins(path):
    pins = json.loads(path.read_text())
    validate_pins(pins)
    require(
        pins["audience"] == "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001"
    )
    return pins


async def main():
    server = build(project_pins(Path(sys.argv[1])))
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
