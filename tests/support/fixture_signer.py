"""Disposable signer process for rehearsal.py. Only synthetic inputs."""

import asyncio
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from mcp.server.stdio import stdio_server

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.mcp.signer_mcp import build
from ztatement.adapters.rakazo.source_adapter import RakazoSource
from ztatement.statements import Signer


def source(root, key):
    def read(mid):
        return json.loads((root / "messages.json").read_text())[mid]

    return RakazoSource(read, key, "lab", "person", "room", "lab-t3")


async def serve(root):
    source_key, signer_key = [
        Ed25519PrivateKey.from_private_bytes((root / name).read_bytes())
        for name in ("source", "signer")
    ]
    adapter = source(root, source_key)
    rows = json.loads((root / "messages.json").read_text())
    (reply_id,) = [mid for mid, row in rows.items() if row["replyToMessageId"]]
    service = Signer(
        root / "sign.db",
        signer_key,
        source_key.public_key(),
        Ed25519PublicKey.from_public_bytes((root / "owner.pub").read_bytes()),
        ("lab", "person"),
        lambda ref, sid: adapter.current(reply_id, ref, sid),
    )
    server = build(service)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(serve(Path(sys.argv[1])))
