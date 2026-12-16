"""Source-to-receiver transfer with separate private stores, pins and network clients."""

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

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.harness import invoke
from tests.support.https import certificate, client, https
from ztatement.mcp.central import build
from ztatement.runtime.delivery import accept, listener, send, snapshot, sweep
from ztatement.runtime.observations import TTL, Store, verify
from ztatement.statements import seal


def denied(fn, *args):
    try:
        fn(*args)
    except (ValueError, LookupError, TypeError):
        return
    raise AssertionError("accepted invalid transfer")


async def run(root):
    now = int(time.time())
    key = Ed25519PrivateKey.generate()
    cfg = {
        "space": "s",
        "group": "g",
        "thread": "t",
        "subject": "owner",
        "collector": "source",
        "audience": "lab",
        "public": key.public_key().public_bytes_raw().hex(),
    }
    src = cfg | {"startCursor": -1, "db": str(root / "source.db")}
    dest = cfg | {"db": str(root / "receiver.db")}
    store = Store(src, key)

    def event(seq, mid="m", parent=None, kind="created"):
        return {
            "spaceId": "s",
            "threadId": "t",
            "type": "thread.message." + kind,
            "seq": seq,
            "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
            "payload": {
                "author": {"id": "owner"},
                "role": "user",
                "messageId": mid,
                "replyToMessageId": parent,
                "blocks": [{"kind": "text", "text": "no plaintext on the wire"}],
            },
        }

    q = {
        "messageId": "m",
        "replyTo": "",
        "textSha256": sha256(b"no plaintext on the wire").hexdigest(),
    }
    store.ingest(event(0), now)
    store.ingest(event(1, "r", "m"), now)
    first = snapshot(src, key, now)
    assert "no plaintext" not in json.dumps(first)
    for bad in (
        dest | {"group": "other"},
        dest | {"thread": "other"},
        dest | {"subject": "other"},
    ):
        denied(accept, bad, first, now)
    denied(accept, dest, first, now + 301)
    denied(accept, dest, first, now - 301)
    assert not Path(dest["db"]).exists()
    mirror = cfg | {"directory": str(root)}
    from ztatement.runtime.observations import scope

    receiving_file = root / (scope(cfg) + ".db")
    denied(accept, mirror | {"audience": "other"}, first, now)
    denied(accept, mirror | {"subject": "other"}, first, now)
    denied(accept, mirror | {"space": "other"}, first, now)
    assert not receiving_file.exists()
    accept(mirror, first, now)
    assert verify(cfg | {"db": str(receiving_file)}, q, now)["observed"]
    denied(
        verify, cfg | {"db": str(receiving_file), "audience": "another-project"}, q, now
    )
    broken = json.loads(json.dumps(first["body"]))
    broken["receipts"][0]["body"]["textSha256"] = "1" * 64
    denied(accept, dest, seal(key, "rakazo-snapshot-v1", broken), now)
    assert not Path(dest["db"]).exists()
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
    async with await listener(dest, tls | {"source": "127.0.0.2"}) as server:
        tls["port"] = server.sockets[0].getsockname()[1]
        try:
            await send(tls, first)
        except (ValueError, ConnectionError):
            pass
        else:
            raise AssertionError("mTLS accepted a different source address")
        assert not Path(dest["db"]).exists()
    tls["source"] = "127.0.0.1"
    async with await listener(dest, tls) as server:
        tls["port"] = server.sockets[0].getsockname()[1]
        try:
            await send(tls | {"peer": "0" * 64}, first)
        except ValueError:
            pass
        else:
            raise AssertionError("peer mismatch")
        assert not Path(dest["db"]).exists()
        await send(tls, first)
        await send(tls, first)
    store.db.close()
    dest["replica"] = True
    renewal_db = dest | {"db": str(root / "renew.db")}
    accept(renewal_db, first, now)
    assert verify(dest, q, now)["observed"]
    denied(verify, renewal_db, q, now + 121)
    renewal = snapshot(src, key, now + 45)
    accept(renewal_db, renewal, now + 45)
    assert verify(renewal_db, q, now + 121)["observed"]
    denied(accept, renewal_db, first, now + 46)
    denied(verify, renewal_db, q, now + 166)
    token = token_hex(32)
    origin_token = token_hex(32)
    auth = {
        "t3": sha256(token.encode()).hexdigest(),
        "rakazo": sha256(origin_token.encode()).hexdigest(),
    }
    peers = {"t3": "127.0.0.1", "rakazo": "127.0.0.2"}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = "127.0.0.1:" + str(sock.getsockname()[1])
        trust = ssl.create_default_context(cafile=str(cert))
        for wrong in (
            {"t3": "127.0.0.1"},
            peers | {"t3": "0.0.0.0"},
            peers | {"t3": peers["rakazo"]},
        ):
            try:
                build(None, host, auth, None, None, observations=dest, peers=wrong)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid origin binding")
        app = build(None, host, auth, None, None, observations=dest, peers=peers)
        async with (
            https(root, app, sock),
            client("https://" + host + "/mcp", token, trust) as c,
        ):
            async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
                for extra in (
                    {},
                    {"X-Forwarded-For": peers["rakazo"]},
                    {"Forwarded": "for=" + peers["rakazo"]},
                ):
                    r = await http.post(
                        "https://" + host + "/mcp",
                        headers={"Authorization": "Bearer " + origin_token, **extra},
                        json={},
                    )
                    assert r.status_code == 401
            print(
                "PASS mTLS and MCP bind source addresses, cross-role token and forwarding headers denied"
            )
            result = await invoke(c, "verify_observation", **q)
            assert (
                result["observed"]
                and not result["humanPresenceProved"]
                and not result["executionGranted"]
            )
            reply = q | {"messageId": "r", "replyTo": "m"}
            await invoke(c, "verify_observation", **reply)
            store = Store(src, key)
            store.ingest(event(2, kind="updated"), now)
            second = snapshot(src, key, now)
            assert not second["body"]["receipts"]
            denied(
                accept,
                dest,
                seal(key, "rakazo-snapshot-v1", first["body"] | {"receipts": []}),
                now,
            )
            await invoke(c, "verify_observation", **q)
            async with await listener(dest, tls) as server:
                await send(tls, second)
            denied(accept, dest, first, now)
            await invoke(c, "verify_observation", True, **q)
            await invoke(c, "verify_observation", True, **reply)
    store.ingest(event(3, "last"), now)
    accept(dest, snapshot(src, key, now), now)
    store.db.close()
    sweep(dest, now + TTL)
    denied(verify, dest, q | {"messageId": "last"}, now)
    print(
        "PASS source -> pinned TLS -> separate receiver -> HTTPS MCP; scope, peer, freshness, idempotency, rollback, conflict, restart, edit cascade and TTL"
    )


with TemporaryDirectory() as d:
    asyncio.run(run(Path(d)))
