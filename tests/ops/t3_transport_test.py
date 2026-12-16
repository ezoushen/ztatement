"""Exercise a stdio client against a disposable HTTPS-only Space endpoint."""

import asyncio
import os
import secrets
import socket
import ssl
import sys
import time
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.harness import invoke
from tests.support.https import certificate, https
from ztatement.mcp.central import build
from ztatement.runtime.observations import Store


async def test(root, executable, script):
    certificate(root)
    ca = root / "server.pem"
    pin = sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
    other = root / "other"
    other.mkdir()
    certificate(other)
    wrong = other / "server.pem"
    wrong_pin = sha256(ssl.PEM_cert_to_DER_cert(wrong.read_text())).hexdigest()
    key = Ed25519PrivateKey.generate()
    cfg = {
        "space": "test",
        "group": "g",
        "thread": "t",
        "audience": "test",
        "subject": "test-owner",
        "collector": "test-reader",
        "startCursor": -1,
        "public": key.public_key().public_bytes_raw().hex(),
        "db": str(root / "test.db"),
    }
    timestamp = int(time.time())
    store = Store(cfg, key)
    event = {
        "spaceId": "test",
        "threadId": "t",
        "type": "thread.message.created",
        "createdAt": datetime.fromtimestamp(timestamp, UTC).isoformat(),
        "seq": 0,
        "payload": {
            "messageId": "m",
            "role": "user",
            "author": {"id": "test-owner"},
            "blocks": [{"kind": "text", "text": "disposable"}],
        },
    }
    store.ingest(event, timestamp)
    args = {
        "messageId": "m",
        "replyTo": "",
        "textSha256": sha256(b"disposable").hexdigest(),
    }
    token = secrets.token_hex(32)
    auth = {"t3": sha256(token.encode()).hexdigest(), "rakazo": secrets.token_hex(32)}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
        app = build(None, "127.0.0.1:" + port, auth, None, None, observations=cfg)
        async with https(root, app, sock):
            for trust, fp, secret in [
                (ca, wrong_pin, token),
                (wrong, wrong_pin, token),
                (ca, pin, secrets.token_hex(32)),
                (ca, pin, ""),
            ]:
                proc = await asyncio.create_subprocess_exec(
                    executable,
                    "-IB",
                    script,
                    str(trust),
                    fp,
                    port,
                    env={"ZTATEMENT_SPACE_T3_AUTHORIZATION": "Bearer " + secret},
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out, err = await asyncio.wait_for(proc.communicate(b""), 10)
                assert (
                    proc.returncode != 0 and not out and err == b"Connection refused\n"
                ), (proc.returncode, len(out), len(err))
            params = StdioServerParameters(
                command=executable,
                args=["-IB", script, str(ca), pin, port],
                env={"ZTATEMENT_SPACE_T3_AUTHORIZATION": "Bearer " + token},
            )
            async with stdio_client(params) as io, ClientSession(*io) as c:
                await c.initialize()
                assert [t.name for t in (await c.list_tools()).tools] == [
                    "verify_observation"
                ]
                out = await invoke(c, "verify_observation", **args)
                assert (
                    out["observed"]
                    and not out["executionGranted"]
                    and not out["humanPresenceProved"]
                )
                await invoke(
                    c, "verify_observation", True, **(args | {"replyTo": "other"})
                )
                await invoke(
                    c, "verify_observation", True, **(args | {"textSha256": "f" * 64})
                )
                await invoke(c, "request_statement", True)
                store.ingest(
                    event | {"seq": 1, "type": "thread.message.deleted"}, timestamp
                )
                await invoke(c, "verify_observation", True, **args)
    store.db.close()
    print(
        "PASS T3 transport over stdio and pinned HTTPS. Wrong pin, peer, role token, missing credential, wrong reply, changed digest, signing and deleted message refused"
    )


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory() as temp:
        default = [sys.executable, str(here / "ops/clients/t3_transport.py")]
        asyncio.run(test(Path(temp), *(sys.argv[1:] or default)))
