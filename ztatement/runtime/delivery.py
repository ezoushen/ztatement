"""Authenticated source push. The receiver keeps only signed, scoped observations."""

import asyncio
import json
import re
import sqlite3
import ssl
import time
from contextlib import closing
from hashlib import sha256
from http.client import HTTPSConnection
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ztatement.runtime.observations import DOMAIN, FRESHNESS, ID, TTL, scope
from ztatement.source.source_relay import peer, tls
from ztatement.statements import check, digest, require, seal

SNAPSHOT = "rakazo-snapshot-v1"
MAX_BYTES = 4 * 1024 * 1024


def destination(cfg):
    return digest({k: cfg[k] for k in ("space", "subject", "collector", "audience")})


def snapshot(cfg, key, now):
    """Take a consistent snapshot of one trusted local store."""
    uri = Path(cfg["db"]).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("BEGIN")
        binding, cursor = db.execute("SELECT binding,cursor FROM state").fetchone()
        require(binding == digest([scope(cfg), cfg["public"]]))
        receipts = [
            json.loads(row[0])
            for row in db.execute(
                "SELECT signed FROM receipts WHERE expiry>? ORDER BY id", (now,)
            )
        ]
    return seal(
        key,
        SNAPSHOT,
        {
            "destination": destination(cfg),
            "group": cfg["group"],
            "thread": cfg["thread"],
            "scope": scope(cfg),
            "cursor": cursor,
            "issued": now,
            "receipts": receipts,
        },
    )


def checked(key, domain, signed):
    try:
        return check(key, domain, signed)
    except InvalidSignature:
        raise ValueError("untrusted source") from None


def accept(cfg, envelope, now, *, reject_duplicates=False):
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public"]))
    body = checked(key, SNAPSHOT, envelope)
    require(
        set(body)
        == {"destination", "group", "thread", "scope", "cursor", "issued", "receipts"}
        and body["destination"] == destination(cfg)
        and body["scope"]
        == scope(cfg | {"group": body["group"], "thread": body["thread"]})
    )
    if "db" in cfg:
        require(scope(cfg) == body["scope"])
        path = Path(cfg["db"])
    else:
        path = Path(cfg["directory"]) / (body["scope"] + ".db")
    require(path.is_absolute() and not path.is_symlink())
    cursor = body["cursor"]
    require(
        type(cursor) is int
        and cursor >= -1
        and type(body["issued"]) is int
        and -30 <= now - body["issued"] <= FRESHNESS
    )
    require(type(body["receipts"]) is list)
    rows = []
    seen = set()
    for signed in body["receipts"]:
        r = checked(key, DOMAIN, signed)
        require(
            set(r) == {"created", "messageId", "replyTo", "scope", "seq", "textSha256"}
        )
        require(
            r["scope"] == body["scope"]
            and type(r["seq"]) is int
            and 0 <= r["seq"] <= cursor
            and r["seq"] not in seen
        )
        seen.add(r["seq"])
        require(
            re.fullmatch(ID, r["messageId"])
            and (r["replyTo"] == "" or re.fullmatch(ID, r["replyTo"]))
            and r["replyTo"] != r["messageId"]
        )
        require(
            re.fullmatch("[0-9a-f]{64}", r["textSha256"])
            and type(r["created"]) is int
            and r["created"] <= body["issued"] + 30
        )
        expiry = r["created"] + TTL
        if expiry > now:
            rows.append((r["messageId"], expiry, json.dumps(signed, sort_keys=True)))
    binding = digest([body["scope"], cfg["public"]])
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS replica(singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT, cursor INTEGER, issued INTEGER)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY, expiry INTEGER, signed TEXT)"
        )
        prior = db.execute("SELECT binding,cursor,issued FROM replica").fetchone()
        db.execute("DELETE FROM receipts WHERE expiry<=?", (now,))
        if prior:
            require(
                prior[0] == binding
                and prior[1] <= cursor
                and prior[2] <= body["issued"]
            )
            if prior[1] == cursor:
                # A fresh signature may renew unchanged rows. Replaying the same
                # snapshot must not repopulate a strict receiver's cold index.
                require(not reject_duplicates or prior[2] < body["issued"])
                require(
                    db.execute(
                        "SELECT id,expiry,signed FROM receipts ORDER BY id"
                    ).fetchall()
                    == sorted(rows)
                )
                db.execute("UPDATE replica SET issued=?", (body["issued"],))
                return
        db.execute("DELETE FROM receipts")
        db.executemany("INSERT INTO receipts VALUES(?,?,?)", rows)
        db.execute(
            "INSERT OR REPLACE INTO replica VALUES(1,?,?,?)",
            (binding, cursor, body["issued"]),
        )


def sweep(cfg, now):
    if Path(cfg["db"]).is_file():
        with closing(sqlite3.connect(cfg["db"])) as db, db:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("DELETE FROM receipts WHERE expiry<=?", (now,))


def post_claim(connection, data, expected, headers):
    """Call the stateless MCP front over the already pinned mTLS connection."""
    from ztatement.runtime import rotation

    arguments = {"snapshot": json.loads(data)}
    if rotation.ACK in headers:
        arguments["ack"] = headers[rotation.ACK]
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "sign_claim", "arguments": arguments},
    }
    connection.request(
        "POST",
        "/mcp",
        json.dumps(call, separators=(",", ":")).encode(),
        {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    with connection.getresponse() as response:
        require(response.status == 200)
        reply = json.loads(response.read(16384))
        require(reply.get("id") == 1 and "result" in reply)
        result = reply["result"]
        require(result.get("isError") is False)
        receipt = json.loads(result["content"][0]["text"])
        require(receipt["digest"].encode() == expected)
        return receipt.get(rotation.OFFER)


def post_snapshot(config, data, expected):
    context = tls(config, False)
    # The operator may supply just the pinned HTTPS leaf as the trust anchor.
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    headers = {"Content-Type": "application/json"}
    pins = [config["peer"]]
    if "rotationState" in config:
        from ztatement.runtime import rotation

        state, pins = rotation.load(config, context)
        if "ack" in state:
            headers[rotation.ACK] = state["ack"]
    connection = HTTPSConnection(
        config["host"], config["port"], context=context, timeout=20
    )
    with closing(connection):
        connection.connect()
        cert = connection.sock.getpeercert(binary_form=True)
        connected = sha256(cert).hexdigest()
        require(connected in pins)
        if config.get("claimMcp") is True:
            offer = post_claim(connection, data, expected, headers)
            if "rotationState" in config:
                rotation.receive(config, state, pins, connected, offer)
            return
        connection.request("POST", "/messages", data, headers)
        with connection.getresponse() as response:
            require(response.status == 200 and response.read(65) == expected)
            if "rotationState" in config:
                rotation.receive(
                    config, state, pins, connected, response.getheader(rotation.OFFER)
                )


async def send(config, envelope):
    require(type(config.get("claimMcp", False)) is bool)
    if config.get("claimMcp"):
        require(config.get("delivery") == "https")
    data = json.dumps(envelope, separators=(",", ":")).encode()
    require(len(data) <= MAX_BYTES)
    if "delivery" in config:
        require(config["delivery"] == "https" and "edge" not in config)
        return await asyncio.to_thread(
            post_snapshot, config, data, digest(envelope).encode()
        )
    async with asyncio.timeout(20):
        reader, writer = await asyncio.open_connection(
            config.get("edge", config["host"]),
            config["port"],
            ssl=tls(config, False),
            server_hostname=config["host"],
            limit=256,
        )
        try:
            peer(writer, config)
            writer.write(data + b"\n")
            await writer.drain()
            require(await reader.readline() == digest(envelope).encode() + b"\n")
        finally:
            writer.close()


async def listener(cfg, config, *, intake=None, reject_duplicates=False):
    lock = asyncio.Lock()
    if "sources" in cfg:
        require(intake is None and "source" not in config and "peer" not in config)
        by_pin = {s["peer"]: s for s in cfg["sources"].values()}
        require(len(by_pin) == len(cfg["sources"]) > 0)

    async def receive(reader, writer):
        try:
            async with asyncio.timeout(20):
                target = cfg
                if "sources" in cfg:
                    cert = writer.get_extra_info("ssl_object").getpeercert(
                        binary_form=True
                    )
                    target = by_pin[sha256(cert).hexdigest()]
                    require(writer.get_extra_info("peername")[0] == target["address"])
                else:
                    peer(writer, config)
                if intake is not None:
                    from ztatement.runtime.edge_runtime import from_node

                    from_node(writer.get_extra_info("socket"))
                elif "source" in config:
                    require(writer.get_extra_info("peername")[0] == config["source"])
                data = await reader.readuntil(b"\n")
                envelope = json.loads(data)
                async with lock:
                    now = int(time.time())
                    await asyncio.to_thread(
                        accept,
                        target,
                        envelope,
                        now,
                        reject_duplicates=reject_duplicates,
                    )
                    if "index" in target:
                        target["index"].received(envelope["body"], now)
                writer.write(digest(envelope).encode() + b"\n")
                await writer.drain()
        except Exception:  # noqa: BLE001 - do not echo rejected data
            return
        finally:
            writer.close()

    if intake is not None:
        return await asyncio.start_unix_server(
            receive,
            sock=intake,
            ssl=tls(config, True),
            ssl_handshake_timeout=4,
            limit=MAX_BYTES,
        )
    return await asyncio.start_server(
        receive,
        config["bind"],
        config["port"],
        ssl=tls(config, True),
        ssl_handshake_timeout=4,
        limit=MAX_BYTES,
    )
