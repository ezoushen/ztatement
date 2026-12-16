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
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.harness import invoke
from tests.support.https import certificate, https
from tests.support.messages import row
from ztatement.mcp.central import build
from ztatement.runtime.delivery import listener
from ztatement.runtime.observations import scope
from ztatement.runtime.watcher_runtime import publish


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
        "subject": "person",
        "audience": "lab-t3",
        "collector": "fixture",
        "public": key.public_key().public_bytes_raw().hex(),
    }
    source = common | {
        "directory": str(src),
        "activatedAt": int(time.time()) - 300,
        "digestFeed": True,
    }
    mirror = common | {"directory": str(receiver_dir)}
    bound = mirror | {"group": "g", "thread": "room", "replica": True}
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
    page = request(
        {"op": "batch", "group": "g", "thread": "room", "after": -1, "through": 2}
    )
    plan_id, reply_id = sys.argv[1:]
    expected = json.load(sys.stdin)
    assert set(expected) == {plan_id, reply_id}
    assert [e["payload"]["messageId"] for e in page["events"]] == [plan_id, reply_id]
    matched = {}
    with socket.socket() as sock:
        sock.bind((host, 0))
        endpoint = host + ":" + str(sock.getsockname()[1])
        app = build(None, endpoint, auth, None, None, observations=bound)
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-IB",
                str(here / "ops/clients/t3_transport.py"),
                str(receiver_dir / "server.pem"),
                tls["peer"],
                str(sock.getsockname()[1]),
            ],
            env={"ZTATEMENT_SPACE_T3_AUTHORIZATION": "Bearer " + token},
        )
        async with (
            https(receiver_dir, app, sock),
            stdio_client(params) as io,
            ClientSession(*io) as c,
        ):
            await c.initialize()
            assert [tool.name for tool in (await c.list_tools()).tools] == [
                "verify_observation"
            ]
            for event in page["events"]:
                p = event["payload"]
                assert event["threadId"] == "room" and event["spaceId"] == "s"
                assert p["author"]["id"] == "person" and p["role"] == "user"
                mid, parent = p["messageId"], p["replyToMessageId"]
                text = expected[mid]
                assert (
                    "blocks" not in p
                    and p["textSha256"] == sha256(text.encode()).hexdigest()
                )
                assert parent == (None if mid == plan_id else plan_id)
                q = {
                    "messageId": mid,
                    "replyTo": parent or "",
                    "textSha256": sha256(text.encode()).hexdigest(),
                }
                result = await invoke(c, "verify_observation", **q)
                assert (
                    result["observed"] is True
                    and result["messageId"] == mid
                    and result["replyTo"] == q["replyTo"]
                    and result["origin"] == "account-only"
                    and not result["humanPresenceProved"]
                    and not result["executionGranted"]
                )
                matched[mid] = row(mid, text, result["created"], parent)
            for change in (
                {"replyTo": ""},
                {"messageId": "peer", "replyTo": ""},
                {"textSha256": "0" * 64},
            ):
                await invoke(c, "verify_observation", True, **(q | change))
    for folder in (src, receiver_dir):
        assert len(list(folder.glob("*.db"))) == 2
        assert all(
            m["blocks"][0]["text"].encode() not in p.read_bytes()
            for p in folder.glob("*.db")
            for m in matched.values()
        )
    print(
        "PASS PG16 encrypted rows -> Prisma tenant -> digest-only Unix socket -> two isolated stores -> pinned mTLS -> HTTPS MCP -> project stdio transport, exact root/reply and three denials"
    )
    return matched


os.umask(0o077)
with TemporaryDirectory() as folder:
    rows = asyncio.run(check(Path(folder)))
    with Path("matched.json").open("x") as output:
        json.dump(rows, output)
