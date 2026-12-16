"""Test-only receiver for a synthetic signed receipt from probe_sidecar.mjs."""

import asyncio
import json
import socket
import sqlite3
import ssl
import sys
import time
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.harness import invoke
from tests.support.https import certificate, client, https
from ztatement.mcp.central import build
from ztatement.runtime.observations import TTL, verify


async def test(root):
    cfg = {
        "space": "s",
        "group": "g",
        "thread": "t",
        "subject": "u",
        "collector": "lab",
    }
    cfg.update(public=sys.argv[1], db=str(root / "test.db"))
    receipt = json.load(sys.stdin)
    assert set(receipt) == {"body", "signature"}
    assert set(receipt["body"]) == {
        "scope",
        "messageId",
        "replyTo",
        "created",
        "seq",
        "textSha256",
    }
    q = {
        "messageId": "m",
        "replyTo": "",
        "textSha256": sha256("synthetic 內容\n".encode()).hexdigest(),
    }
    db = sqlite3.connect(cfg["db"])
    db.execute("CREATE TABLE receipts(id TEXT PRIMARY KEY, signed TEXT)")
    db.execute("INSERT INTO receipts VALUES('m',?)", (json.dumps(receipt),))
    db.commit()
    assert verify(cfg, q, int(time.time()))["observed"]
    for config, now in [
        (cfg | {"subject": "other"}, int(time.time())),
        (cfg, receipt["body"]["created"] + TTL),
    ]:
        try:
            verify(config, q, now)
        except ValueError:
            continue
        raise AssertionError("wrong scope or expired receipt accepted")
    certificate(root)
    token = token_hex(32)
    auth = {"rakazo": token_hex(32), "t3": sha256(token.encode()).hexdigest()}
    trust = ssl.create_default_context(cafile=str(root / "server.pem"))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = "127.0.0.1:" + str(sock.getsockname()[1])
        async with (
            https(root, build(None, host, auth, None, None, observations=cfg), sock),
            client("https://" + host + "/mcp", token, trust) as c,
        ):
            result = await invoke(c, "verify_observation", **q)
            assert (
                result["origin"] == "account-only"
                and not result["humanPresenceProved"]
                and not result["executionGranted"]
            )
            await invoke(
                c, "verify_observation", True, **(q | {"textSha256": "0" * 64})
            )
            receipt["body"]["seq"] += 1
            db.execute("UPDATE receipts SET signed=?", (json.dumps(receipt),))
            db.commit()
            await invoke(c, "verify_observation", True, **q)
    db.close()
    print(
        "PASS digest-only signed fixture -> HTTPS MCP; wrong scope, expiry, wrong text and altered receipt denied"
    )


with TemporaryDirectory() as folder:
    asyncio.run(test(Path(folder)))
