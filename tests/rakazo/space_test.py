"""Exercise the source-side router with synthetic rows and fixed MCP audiences."""

import asyncio
import json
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

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.harness import invoke
from tests.support.https import certificate, client, https
from ztatement.mcp.central import build
from ztatement.runtime.observations import TTL, verify
from ztatement.runtime.space_watcher import binding, sync_group


def deny(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("unexpected acceptance")


async def run(root, rows):
    key = Ed25519PrivateKey.generate()
    now = int(time.time())
    cfg = {
        "directory": str(root),
        "space": "s",
        "subject": "u",
        "collector": "lab",
        "public": key.public_key().public_bytes_raw().hex(),
    }
    cfg["activatedAt"] = now - 60
    for row in rows:
        row["threadCreatedAt"] = now - 120
    a, b = rows
    assert {(r["groupId"], r["threadId"]) for r in rows} == {
        ("g", "t"),
        ("g2", "other"),
    }

    def sync(row, *events):
        def fetch(thread, cursor, head):
            assert thread == row["threadId"]
            yield from (e for e in events if e["seq"] > cursor)

        return sync_group(cfg, key, row, fetch, now)

    for change in (
        {"memberUserId": "u"},
        {"spaceId": "s2"},
        {"groupId": None},
        {"botId": "bot"},
    ):
        deny(sync, a | change)
    assert not list(root.glob("*.db"))

    def query(mid, parent=""):
        return {
            "messageId": mid,
            "replyTo": parent,
            "textSha256": sha256("synthetic 內容\n".encode()).hexdigest(),
        }

    for row in rows:
        # First discovery only establishes the current head. No history import.
        assert sync(row) == 1
        deny(verify, binding(cfg, row), query(row["payload"]["messageId"]), now)

    def event(row, seq, mid, **patch):
        return row | {
            "seq": seq,
            "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
            "payload": row["payload"] | {"messageId": mid} | patch,
        }

    new = a | {"groupId": "g-new", "threadId": "thread-new", "threadCreatedAt": now - 1}
    assert sync(new, event(new, 1, "initial")) == 1
    assert verify(binding(cfg, new), query("initial"), now)["observed"]
    deny(
        sync,
        new | {"cursor": 2},
        event(new, 2, "old") | {"createdAt": "2000-01-01T00:00:00+00:00"},
    )
    for row, mid in [(a, "first"), (b, "second")]:
        e = event(row, 2, mid)
        assert sync(row | {"cursor": 2}, e, e) == 2
        assert sync(row | {"cursor": 2}, e) == 2
        assert (
            sync(row | {"cursor": 3}, event(row, 3, "reply", replyToMessageId=mid)) == 3
        )
        deny(sync, row)
    aa, bb = [binding(cfg, r) for r in rows]
    deny(sync, a | {"cursor": 4}, event(b, 4, "bad"))
    assert sync(a | {"cursor": 4}, event(a, 4, "peer", author={"id": "other"})) == 4
    deny(verify, aa, query("peer"), now)
    deny(verify, aa, query("first"), now + TTL)
    deny(verify, aa | {"group": "g2"}, query("first"), now)
    assert all(
        "synthetic 內容".encode() not in path.read_bytes() for path in root.glob("*.db")
    )
    certificate(root)
    trust = ssl.create_default_context(cafile=str(root / "server.pem"))
    token = token_hex(32)
    auth = {"t3": sha256(token.encode()).hexdigest(), "rakazo": token_hex(32)}
    for bound, mid, other in [(aa, "first", "second"), (bb, "second", "first")]:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            host = "127.0.0.1:" + str(sock.getsockname()[1])
            async with (
                https(
                    root, build(None, host, auth, None, None, observations=bound), sock
                ),
                client("https://" + host + "/mcp", token, trust) as c,
            ):
                out = await invoke(c, "verify_observation", **query("reply", mid))
                assert (
                    out["observed"]
                    and not out["executionGranted"]
                    and not out["humanPresenceProved"]
                )
                await invoke(c, "verify_observation", True, **query("reply", other))
                await invoke(c, "verify_observation", True, **query(other))
    assert (
        sync(
            a | {"cursor": 5}, event(a, 5, "first") | {"type": "thread.message.updated"}
        )
        == 5
    )
    deny(verify, aa, query("reply", "first"), now)
    assert verify(bb, query("reply", "second"), now)["observed"]
    assert (
        sync(b | {"cursor": 4}, event(b, 4, "second") | {"type": "thread.cleared"}) == 4
    )
    deny(verify, bb, query("second"), now)
    print(
        "PASS space routing: separate heads, existing heads skipped, new group first post captured, replay, scope, peer, expiry, edit and clear isolation; HTTPS MCP rejects cross-group text and parent reuse"
    )


with TemporaryDirectory() as folder:
    asyncio.run(run(Path(folder), json.load(sys.stdin)))
