"""Test the private socket and HTTPS paths against the disposable Prisma test server."""

import asyncio
import json
import os
import socket
import ssl
import sys
import time
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from central import build
from central_test import certificate, client, https
from delivery import listener
from integration import invoke
from observations import scope
from watcher_runtime import publish


def request(body):
    path = Path.cwd() / "fixture.sock"
    assert path.is_socket() and path.stat().st_uid == os.geteuid()
    assert not path.parent.stat().st_mode & 0o077
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(8)
        sock.connect(str(path))
        sock.sendall(json.dumps(body).encode() + b"\n")
        with sock.makefile("rb") as stream:
            return json.loads(stream.readline(1048576))


async def check(root):
    src, receiver_dir = root / "source", root / "receiver"
    for folder in (src, receiver_dir):
        folder.mkdir()
        certificate(folder)

    def peer(local, remote):
        ca = remote / "server.pem"
        return {
            "cert": str(local / "server.pem"),
            "key": str(local / "server.key"),
            "ca": str(ca),
            "peer": sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest(),
        }

    key = Ed25519PrivateKey.generate()
    common = {
        "space": "s",
        "subject": "u",
        "audience": "isolated",
        "collector": "fixture",
        "public": key.public_key().public_bytes_raw().hex(),
    }
    source = common | {"directory": str(src), "activatedAt": int(time.time()) - 300}
    mirror = common | {"directory": str(receiver_dir)}
    bound = mirror | {"group": "g", "thread": "t", "replica": True}
    bound["db"] = str(receiver_dir / (scope(bound) + ".db"))
    host = "127.0.0.1"
    async with await listener(
        mirror, peer(receiver_dir, src) | {"bind": host, "port": 0}
    ) as server:
        tls = peer(src, receiver_dir) | {"host": host, "port": server.sockets[0].getsockname()[1]}
        ack = {}
        await publish({"store": source, "tls": tls}, key, request, ack)
        assert len(ack) == 2
    token = token_hex(32)
    auth = {"t3": sha256(token.encode()).hexdigest(), "rakazo": token_hex(32)}
    q = {
        "messageId": "r",
        "replyTo": "m",
        "textSha256": sha256("fixture 自動驗證".encode()).hexdigest(),
    }
    with socket.socket() as sock:
        sock.bind((host, 0))
        endpoint = host + ":" + str(sock.getsockname()[1])
        app = build(None, endpoint, auth, None, None, observations=bound)
        ctx = ssl.create_default_context(cafile=str(receiver_dir / "server.pem"))
        async with (
            https(receiver_dir, app, sock),
            client("https://" + endpoint + "/mcp", token, ctx) as c,
        ):
            for args in (q, q | {"messageId": "m", "replyTo": ""}):
                result = await invoke(c, "verify_observation", **args)
                assert (
                    result["origin"] == "account-only"
                    and not result["humanPresenceProved"]
                    and not result["executionGranted"]
                )
            for change in (
                {"replyTo": ""},
                {"messageId": "peer", "replyTo": ""},
                {"textSha256": "0" * 64},
            ):
                await invoke(c, "verify_observation", True, **(q | change))
    for folder in (src, receiver_dir):
        assert len(list(folder.glob("*.db"))) == 2
        assert all(
            "自動驗證".encode() not in p.read_bytes() for p in folder.glob("*.db")
        )
    print(
        "PASS PG16 encrypted rows -> Prisma tenant -> Unix socket -> two isolated stores -> pinned mTLS -> HTTPS MCP, exact root/reply and three denials"
    )


os.umask(0o077)
with TemporaryDirectory() as folder:
    asyncio.run(check(Path(folder)))
