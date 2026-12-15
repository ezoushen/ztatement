"""In-process host fixture, distinct SQLite directories and real mutual TLS."""

import asyncio
import ssl
import sys
import time
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from central_test import certificate
from delivery import listener
from observations import TTL, scope, verify
from watcher_runtime import publish, purge_all


async def exercise(root):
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
    receiver = common | {"directory": str(dst)}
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
                    if seq == 0
                    else "thread.cleared"
                    if seq == 3
                    else "skip",
                    "spaceId": "s",
                    "threadId": q["thread"],
                    "seq": seq,
                    "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
                    "payload": {
                        "messageId": "m",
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
        groups[0]["cursor"] = 3
        await publish(cfg, key, req, {})

        def dest(t):
            bound = receiver | {"thread": t, "group": "g" + t}
            return bound | {"db": str(dst / (scope(bound) + ".db"))}

        q = {
            "messageId": "m",
            "textSha256": sha256(b"fixture").hexdigest(),
            "replyTo": "",
        }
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


with TemporaryDirectory() as d:
    asyncio.run(exercise(Path(d)))
