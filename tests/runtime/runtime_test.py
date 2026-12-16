"""In-process host fixture, distinct SQLite directories and real mutual TLS."""

import asyncio
import socket
import ssl
import sys
import time
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from unittest import TestCase

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.harness import invoke
from tests.support.https import certificate, client, https
from ztatement.mcp.central import build
from ztatement.runtime.delivery import listener
from ztatement.runtime.observations import TTL, SpaceIndex, scope, verify
from ztatement.runtime.watcher_runtime import publish, purge_all


async def exercise(root, direct=False):
    now = int(time.time())
    key = Ed25519PrivateKey.generate()
    common = {
        "space": "s",
        "subject": "u",
        "collector": "watcher",
        "public": key.public_key().public_bytes_raw().hex(),
        "audience": "lab",
    }
    src = root / "src"
    dst = root / "dst"
    src.mkdir()
    dst.mkdir()
    source = common | {"directory": str(src), "activatedAt": now - 30}
    receiver = common | {"directory": str(dst), "index": SpaceIndex()}
    certificate(root)
    cert = root / "server.pem"
    tls = {
        "cert": str(cert),
        "key": str(root / "server.key"),
        "ca": str(cert),
        "peer": sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest(),
        "host": "127.0.0.1",
        "bind": "127.0.0.1",
        "port": 0,
    }
    groups = [
        {
            "threadId": t,
            "spaceId": "s",
            "groupId": "g" + t,
            "threadCreatedAt": now - 5,
            "cursor": 2,
            "memberUserId": None,
            "botId": None,
        }
        for t in ("a", "b")
    ]

    if direct:
        groups[1].update(
            groupId="dm_" + "d" * 64, threadCreatedAt=now - 120, directFrom=now - 10
        )

    def req(q):
        if q["op"] == "groups":
            return groups
        assert q["thread"] in ("a", "b")
        seq = q["after"] + 1
        return {
            "cursor": seq,
            "events": []
            if seq == 1
            else [
                {
                    "type": "thread.message.created"
                    if seq in (0, 2)
                    else "thread.cleared"
                    if seq == 3
                    else "skip",
                    "spaceId": "s",
                    "threadId": q["thread"],
                    "seq": seq,
                    "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
                    "payload": {
                        "messageId": "m" if seq == 0 else q["thread"],
                        "role": "user",
                        "author": {"id": "u"},
                        "blocks": [{"kind": "text", "text": "fixture"}],
                    },
                }
            ],
        }

    cfg = {"store": source, "tls": tls}
    ack = {}
    async with await listener(receiver, tls) as service:
        tls["port"] = service.sockets[0].getsockname()[1]
        try:
            await publish(cfg | {"tls": tls | {"peer": "0" * 64}}, key, req, ack)
        except ValueError:
            pass
        else:
            raise AssertionError("wrong pin")
        assert not ack and not list(dst.iterdir())
        await publish(cfg, key, req, ack)
        assert sorted(item[0] for item in ack.values()) == [2, 2]
        for name in ack:
            ack[name] = (2, now - 60)
        await publish(cfg, key, req, ack)
        assert all(item[1] >= now for item in ack.values())
        q = {
            "messageId": "m",
            "textSha256": sha256(b"fixture").hexdigest(),
            "replyTo": "",
        }
        # A duplicate across groups has no unambiguous scope.
        with TestCase().assertRaises(ValueError):
            verify(receiver, q, now)
        a = q | {"messageId": "a"}
        for changed in (
            {"space": "s2"},
            {"audience": "other"},
            {"subject": "v"},
            {"index": SpaceIndex()},
        ):
            with TestCase().assertRaises(ValueError):
                verify(receiver | changed, a, now)
        with TestCase().assertRaises(ValueError):
            verify(receiver, a, now + 180)
        token = token_hex(32)
        auth = {"t3": sha256(token.encode()).hexdigest(), "rakazo": token_hex(32)}
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            host = "127.0.0.1:" + str(sock.getsockname()[1])
            app = build(None, host, auth, None, None, observations=receiver)
            async with (
                https(root, app, sock),
                client(
                    "https://" + host + "/mcp",
                    token,
                    ssl.create_default_context(cafile=str(cert)),
                ) as c,
            ):
                for mid in ("a", "b"):
                    assert (
                        await invoke(
                            c, "verify_observation", **(q | {"messageId": mid})
                        )
                    )["observed"]
                await invoke(c, "verify_observation", True, **q)
                await invoke(c, "verify_observation", True, **(a | {"replyTo": "b"}))
        receiver["index"] = SpaceIndex()
        await publish(cfg, key, req, {})
        assert verify(receiver, a, now)["observed"]
        groups[0]["cursor"] = 3
        await publish(cfg, key, req, {})

        def dest(t):
            route = next(row["groupId"] for row in groups if row["threadId"] == t)
            bound = common | {"thread": t, "group": route}
            return bound | {"db": str(dst / (scope(bound) + ".db"))}

        assert verify(receiver, q, now)["observed"]
        with TestCase().assertRaises(ValueError):
            verify(receiver, a, now)
        print(
            "PASS two groups via HTTPS MCP, ambiguous IDs, context, stale, recipient, restart and clear isolation"
        )
        assert verify(dest("b"), q, now)["observed"]
        try:
            verify(dest("a"), q, now)
        except ValueError:
            pass
        else:
            raise AssertionError("clear")
        for folder in (src, dst):
            purge_all(folder, now + TTL)
            assert all(b"fixture" not in p.read_bytes() for p in folder.glob("*.db"))
        try:
            verify(dest("b"), q, now)
        except ValueError:
            pass
        else:
            raise AssertionError("detached group expiry")
    print(
        "PASS source paging, zero-based first post, TLS outage and retry, two replicas, restart, clear isolation, detached group cleanup"
    )


for direct in (False, True):
    with TemporaryDirectory() as d:
        asyncio.run(exercise(Path(d), direct))
        if direct:
            print(
                "PASS group and existing Bot DM together, first approved post to HTTPS MCP"
            )
