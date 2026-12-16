"""Exercise the installed roles with a portable, disposable signed test vector."""

import asyncio
import json
import os
import socket
import ssl
import sys
import time
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

sys.path[:0] = [
    str(Path(__file__).resolve().parent),
    str(Path.cwd()),
    str(Path.cwd() / "vendor"),
]
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mesh_check import identity

from ztatement.runtime.delivery import accept, listener, send, snapshot
from ztatement.runtime.observations import SpaceIndex
from ztatement.runtime.space_watcher import binding
from ztatement.runtime.watcher_runtime import collect, query
from ztatement.statements import digest

BASE = {
    "space": "fixture",
    "subject": "synthetic-owner",
    "collector": "test-source",
    "audience": "lab-only",
}
HOST = "127.0.0.1"


def generate(folder, feed=None):
    now = int(time.time())
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    cfg = BASE | {"directory": str(folder), "activatedAt": now - 60, "public": public}
    row = {
        "threadId": "t",
        "groupId": "g",
        "spaceId": "fixture",
        "memberUserId": None,
        "botId": None,
        "threadCreatedAt": now - 2,
    }

    def request(q):
        assert (
            q["group"] == "g" and q["thread"] == "t" and q["after"] == q["through"] - 1
        )
        i = q["through"]
        event = {
            "spaceId": "fixture",
            "threadId": "t",
            "type": "thread.message.created" if i < 2 else "thread.message.updated",
            "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
            "seq": i,
            "payload": {
                "author": {"id": BASE["subject"]},
                "role": "user",
                "messageId": "r" if i == 1 else "m",
                "replyToMessageId": "m" if i == 1 else None,
                "blocks": [{"kind": "text", "text": "fixture 自動驗證"}],
            },
        }
        return {"cursor": i, "events": [event]}

    def socket_request(q):
        return query(feed, q)

    if feed:
        cfg["digestFeed"] = True
        try:
            query(feed | {"uid": -1}, {"op": "groups"})
        except ValueError:
            pass
        else:
            raise AssertionError("unexpected socket owner accepted")
    signed = []
    for i in range(3):
        if feed:
            (row,) = socket_request({"op": "groups"})
            assert row["cursor"] == i
        else:
            row["cursor"] = i
        assert collect(cfg, key, row, socket_request if feed else request, now) == i
        signed.append(snapshot(binding(cfg, row), key, now))
    assert [len(s["body"]["receipts"]) for s in signed] == [1, 2, 0]
    assert all("自動驗證".encode() not in p.read_bytes() for p in folder.glob("*.db"))
    return {"public": public, "proofs": signed}


async def exercise(folder, data, identity):
    from contextlib import AsyncExitStack

    import httpx
    import uvicorn
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    from ztatement.mcp.central import build

    store = BASE | {"directory": str(folder), "public": data["public"]}
    store["index"] = SpaceIndex()

    def pair(name):
        sub = folder / name
        sub.mkdir()
        cert = identity(sub, HOST)
        (sub / "local.pem").write_text(cert)
        return {"cert": str(sub / "local.pem"), "key": str(sub / "local.key")}, sha256(
            ssl.PEM_cert_to_DER_cert(cert)
        ).hexdigest()

    src, sp = pair("source")
    dst, dp = pair("receiver")
    src.update(host=HOST, ca=dst["cert"], peer=dp)
    dst.update(bind=HOST, ca=src["cert"], peer=sp, port=0)
    first, both, removed = data["proofs"]
    async with await listener(store, dst) as live:
        src.update(port=live.sockets[0].getsockname()[1])
        await send(src, first)
        await send(src, both)
        await send(src, both)
        for fail in (first, both | {"body": both["body"] | {"thread": "other"}}):
            try:
                accept(store, fail, int(time.time()))
            except ValueError:
                pass
            else:
                raise AssertionError("rollback or tamper")
        print(
            "PASS receiver Space index, loopback two certificate mTLS, ordered snapshots, retries, rollback and tampering denied"
        )
        roles = {role: token_hex(32) for role in ("t3", "rakazo", "grok")}
        auth = {role: sha256(v.encode()).hexdigest() for role, v in roles.items()}
        trust = ssl.create_default_context(cafile=dst["cert"])
        args = {
            "messageId": "r",
            "replyTo": "m",
            "textSha256": sha256("fixture 自動驗證".encode()).hexdigest(),
        }
        for turn in (0, 1):
            with socket.socket() as sock:
                sock.bind((HOST, 0))
                host = HOST + ":" + str(sock.getsockname()[1])
                url = "https://" + host + "/mcp"
                app = build(None, host, auth, None, None, observations=store)
                server = uvicorn.Server(
                    uvicorn.Config(
                        app,
                        ssl_certfile=dst["cert"],
                        ssl_keyfile=dst["key"],
                        proxy_headers=False,
                        access_log=False,
                        log_level="error",
                        ws="none",
                    )
                )
                task = asyncio.create_task(server.serve(sockets=[sock]))
                try:
                    async with asyncio.timeout(12):
                        while not server.started:
                            if task.done():
                                await task
                            await asyncio.sleep(0.02)
                    async with httpx.AsyncClient(verify=trust, trust_env=False) as h:
                        assert (await h.get(url)).status_code == 401
                    async with AsyncExitStack() as stack:
                        clients = []
                        for token in roles.values():
                            http = await stack.enter_async_context(
                                httpx.AsyncClient(
                                    verify=trust,
                                    trust_env=False,
                                    headers={"Authorization": "Bearer " + token},
                                )
                            )
                            r, w, _ = await stack.enter_async_context(
                                streamable_http_client(url, http_client=http)
                            )
                            c = await stack.enter_async_context(ClientSession(r, w))
                            await c.initialize()
                            assert [t.name for t in (await c.list_tools()).tools] == [
                                "verify_observation"
                            ]
                            clients.append(c)
                            reply = await c.call_tool("verify_observation", args)
                            result = json.loads(reply.content[0].text)
                            assert (
                                result["observed"]
                                and result["origin"] == "account-only"
                                and not result["executionGranted"]
                                and not result["humanPresenceProved"]
                            )
                            for change in (
                                {"messageId": "other"},
                                {"replyTo": "other"},
                                {"textSha256": "f" * 64},
                            ):
                                assert (
                                    await c.call_tool(
                                        "verify_observation", args | change
                                    )
                                ).isError
                        if turn:
                            await send(src, removed)
                            for c in clients:
                                assert (
                                    await c.call_tool("verify_observation", args)
                                ).isError
                finally:
                    server.should_exit = True
                    await task
        print(
            "PASS receiver HTTPS MCP, missing credentials rejected, T3, Rakazo, Grok SDK roles, exact reply, wrong message, parent, digest denied, server restart and edit invalidation"
        )


if __name__ == "__main__":
    os.umask(0o077)
    assert os.geteuid() != 0 and sys.flags.optimize == 0
    role = Path("ROLE").read_text().strip()
    with TemporaryDirectory() as folder:
        if role == "source":
            feed = (
                None
                if len(sys.argv) == 1
                else {"socket": sys.argv[1], "uid": os.geteuid()}
            )
            print(json.dumps(generate(Path(folder), feed)))
        else:
            assert role == "receiver"
            data = json.load(sys.stdin)
            print("test vector", digest(data), flush=True)
            asyncio.run(exercise(Path(folder), data, identity))
