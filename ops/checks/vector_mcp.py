"""Project rehearsal of a single synthetic signed vector. No remote credentials."""

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp.server.stdio import stdio_server

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ztatement.runtime.delivery import accept
from ztatement.runtime.observations import server
from ztatement.statements import digest, require


async def run():
    vector = json.loads(Path(sys.argv[1]).read_bytes())
    require(digest(vector) == sys.argv[2])
    with TemporaryDirectory() as folder:
        cfg = {
            "space": "fixture",
            "subject": "synthetic-owner",
            "collector": "test-source",
            "audience": "lab-only",
            "group": "g",
            "thread": "t",
            "public": vector["public"],
            "replica": True,
            "db": str(Path(folder) / "fixture.db"),
        }
        for proof in vector["proofs"][:2]:
            accept(cfg, proof, int(time.time()))
        app = server(cfg)
        async with stdio_server() as (read, write):
            await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(run())
