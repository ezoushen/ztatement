"""Synthetic owner-account events, persistent collector and isolated HTTPS verification."""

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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.support.harness import invoke
from tests.support.https import certificate, client, https
from ztatement.mcp.central import build
from ztatement.runtime.observations import TTL, Store, verify


async def run(root):
    now = int(time.time())
    key = Ed25519PrivateKey.generate()
    cfg = {
        "collector": "collector-1",
        "startCursor": 0,
        "space": "workspace-1",
        "thread": "thread-1",
        "group": "group-1",
        "subject": "user-1",
        "public": key.public_key().public_bytes_raw().hex(),
        "db": str(root / "observations.db"),
    }

    def event(seq, mid, **extra):
        payload = {
            "messageId": mid,
            "author": {"id": "user-1"},
            "role": "user",
            "blocks": [{"kind": "text", "text": "synthetic private text"}],
        }
        return {
            "spaceId": "workspace-1",
            "threadId": "thread-1",
            "seq": seq,
            "type": "thread.message.created",
            "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
            "payload": payload | extra,
        }

    def query(mid, parent=""):
        return {
            "messageId": mid,
            "replyTo": parent,
            "textSha256": sha256(b"synthetic private text").hexdigest(),
        }

    signed_feed = cfg | {"db": str(root / "projected.db"), "digestFeed": True}
    projected = Store(signed_feed, key)
    original = event(1, "owner")
    item = original["payload"].copy()
    del item["blocks"]
    item.update(replyToMessageId=None, textSha256=query("owner")["textSha256"])
    store = Store(cfg, key)
    for target, malformed in (
        (store, item),
        (projected, original["payload"]),
        (projected, item | {"blocks": []}),
        (projected, item | {"textSha256": "a" * 63}),
        (projected, item | {"textSha256": "G" * 64}),
        (projected, item | {"author": {"id": "user-1", "extra": True}}),
    ):
        try:
            target.ingest(original | {"payload": malformed}, now)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid feed shape accepted")
        assert target.cursor == 0
    projected.ingest(original | {"payload": item}, now)
    projected.db.close()
    assert verify(signed_feed, query("owner"), now)["observed"]
    print(
        "PASS digest and raw inputs are distinct, rejected data cannot advance the cursor"
    )
    for e in [
        event(1, "other", author={"id": "user-2"}),
        event(2, "bot", role="bot"),
        event(3, "bot2", botId="bot-1"),
    ]:
        store.ingest(e, now)
    assert store.db.execute("select count(*) from receipts").fetchone() == (0,)
    store.ingest(event(4, "owner"), now)
    store.ingest(event(5, "api", replyToMessageId="owner"), now)
    store.ingest(event(5, "api", replyToMessageId="owner"), now)
    assert store.db.execute("select count(*) from receipts").fetchone() == (2,)
    store.db.close()
    assert b"synthetic private text" not in Path(cfg["db"]).read_bytes()
    store = Store(cfg, key)
    assert store.cursor == 5
    q = query("api", "owner")
    assert verify(cfg, q, now + TTL - 1)["observed"]
    for config, args, clock in [
        (cfg, q, now + TTL),
        (cfg, query("api"), now),
        (cfg, q | {"textSha256": "0" * 64}, now),
        (cfg | {"subject": "other"}, q, now),
        (cfg | {"collector": "other"}, q, now),
    ]:
        try:
            verify(config, args, clock)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid observation")
    certificate(root)
    tokens = {r: token_hex(32) for r in ("rakazo", "grok", "t3")}
    auth = {r: sha256(v.encode()).hexdigest() for r, v in tokens.items()}
    trust = ssl.create_default_context(cafile=str(root / "server.pem"))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = "127.0.0.1:" + str(sock.getsockname()[1])
        app = build(None, host, auth, None, None, observations=cfg)
        async with https(root, app, sock):
            for token in tokens.values():
                async with client("https://" + host + "/mcp", token, trust) as c:
                    assert [x.name for x in (await c.list_tools()).tools] == [
                        "verify_observation"
                    ]
                    out = await invoke(c, "verify_observation", **q)
                    assert out["observed"] and out["origin"] == "account-only"
                    assert (
                        not out["humanPresenceProved"] and not out["executionGranted"]
                    )
                    await invoke(c, "verify_observation", True, **query("api"))
                    await invoke(c, "verify_observation", True, **query("bot"))
            store.ingest(event(6, "owner") | {"type": "thread.message.updated"}, now)
            async with client("https://" + host + "/mcp", tokens["t3"], trust) as c:
                await invoke(c, "verify_observation", True, **q)
    store.ingest(event(7, "new"), now)
    store.ingest(event(8, "new") | {"type": "thread.message.deleted"}, now)
    assert store.db.execute("select count(*) from receipts").fetchone() == (0,)
    store.ingest(event(9, "last"), now)
    store.ingest(event(10, "clear") | {"type": "thread.cleared"}, now)
    assert store.db.execute("select count(*) from receipts").fetchone() == (0,)
    store.ingest(event(11, "next"), now)
    try:
        store.ingest(event(12, "bad") | {"threadId": "other"}, now)
    except ValueError:
        pass
    else:
        raise AssertionError("wrong thread")
    assert store.cursor == 11
    store.purge(now + TTL - 1)
    assert store.db.execute("select count(*) from receipts").fetchone() == (1,)
    store.purge(now + TTL)
    assert store.db.execute("select count(*) from receipts").fetchone() == (0,)
    store.db.close()
    print(
        "PASS implicit account observation, owner/API same policy, no bot or other account, no plaintext, restart, duplicate, exact text and parent, edit, expiry, three HTTPS MCP clients"
    )


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        asyncio.run(run(Path(tmp)))
