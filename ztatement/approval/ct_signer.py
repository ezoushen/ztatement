"""Host-launched stdio signer. The caller cannot select keys, policy or live source."""

import asyncio
import json
import os
import re
import socket
import stat
import sys
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from mcp.server.stdio import stdio_server

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.approval.acceptance import (
    account_only_statement,
    account_statement,
    validate_pins,
)
from ztatement.mcp.signer_mcp import build
from ztatement.statements import Signer, check, digest, require, validate


class AcceptanceSigner(Signer):
    def sign(self, proof):
        require(set(proof) == {"source", "approval"})
        body = check(self.source_key, "source", proof["source"])
        validate(body)
        account_statement(body)
        require(body["issued"] <= self.clock() < body["expires"])
        require(all(body[k] == self.pins[k] for k in ("audience", "conversation")))
        approval = check(self.owner_key, "approve", proof["approval"])
        require(approval == {"sid": digest(body), "signer": self.pins["signer"]})
        return super().sign(proof["source"])


class AccountOnlySigner(Signer):
    """One statement per plain account reply to a card. The source proof suffices: no owner UV."""

    def sign(self, proof):
        require(set(proof) == {"source"})
        body = check(self.source_key, "source", proof["source"])
        validate(body)
        account_only_statement(body)
        require(body["issued"] <= self.clock() < body["expires"])
        require(all(body[k] == self.pins[k] for k in ("audience", "conversation")))
        return super().sign(proof["source"])


def current(path, key, ref, sid):
    query = {"ref": ref, "sid": sid, "challenge": token_hex(32)}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(3)
        channel.connect(path)
        channel.sendall(json.dumps(query).encode() + b"\n")
        with channel.makefile("rb") as stream:
            line = stream.readline(2048)
    require(line.endswith(b"\n"))
    reply = check(key, "current", json.loads(line))
    require(
        type(reply["active"]) is bool and reply == query | {"active": reply["active"]}
    )
    return reply["active"]


def load_service(path):
    pins = json.loads(path.read_text())
    owner = pins.pop("owner")
    key_path, ledger, endpoint = [
        Path(pins.pop(k)) for k in ("key", "ledger", "current")
    ]
    validate_pins(pins)
    require(
        re.fullmatch("[0-9a-f]{64}", owner)
        and owner not in (pins["source"], pins["signer"])
    )
    require(all(p.is_absolute() for p in (key_path, ledger, endpoint)))
    info = key_path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o077 == 0)
    key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
    require(key.public_key().public_bytes_raw().hex() == pins["signer"])
    source = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pins["source"]))
    require(ledger.is_file() and not ledger.is_symlink())
    profile = {"acceptance": AcceptanceSigner, "account-only": AccountOnlySigner}
    service = profile[pins["profile"]](
        ledger,
        key,
        source,
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(owner)),
        (pins["issuer"], pins["subject"]),
        lambda ref, sid: current(str(endpoint), source, ref, sid),
    )
    single = service.db.execute(
        "SELECT sql FROM sqlite_master WHERE name='single_statement'"
    ).fetchone()
    # The acceptance ledger admits one SID for life; the account-only ledger one SID per reply.
    require(
        single == ("CREATE UNIQUE INDEX single_statement ON records((1))",)
        if pins["profile"] == "acceptance"
        else single is None
    )
    service.pins = pins
    return service


async def main():
    os.umask(0o077)
    service = load_service(Path(sys.argv[1]))
    server = build(service)
    try:
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
    finally:
        service.db.close()


if __name__ == "__main__":
    asyncio.run(main())
