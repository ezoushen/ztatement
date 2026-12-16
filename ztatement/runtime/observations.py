"""Account observations from a trusted host pipe. Never expose ingestion to MCP."""

import asyncio
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.statements import check, digest, require, seal

TTL = 14 * 86400
FRESHNESS = 120
DOMAIN = "rakazo-account-observation-v1"
ID = r"[a-zA-Z0-9_-]{1,192}"


def scope(cfg):
    values = {k: cfg[k] for k in ("space", "thread", "group", "subject", "collector")}
    require(all(re.fullmatch(ID, v) for v in values.values()))
    require(values["collector"] != values["subject"])
    if "audience" in cfg:
        require(re.fullmatch("[A-Za-z0-9_:.@/-]{1,192}", cfg["audience"]))
        values["audience"] = cfg["audience"]
    return digest(values)


def content_digest(payload, digest_feed):
    if digest_feed:
        require(
            set(payload)
            == {"role", "author", "messageId", "replyToMessageId", "textSha256"}
            and set(payload["author"]) == {"id"}
        )
        value = payload["textSha256"]
        require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value))
        return value
    require("textSha256" not in payload)
    blocks = payload["blocks"]
    if (
        len(blocks) != 1
        or set(blocks[0]) != {"kind", "text"}
        or blocks[0]["kind"] != "text"
    ):
        return None
    text = blocks[0]["text"]
    if (
        not isinstance(text, str)
        or not text.strip()
        or payload.get("replyQuote")
        or payload.get("replyQuotes")
    ):
        return None
    return sha256(text.encode()).hexdigest()


class Store:
    def __init__(self, cfg, key):
        require(key.public_key().public_bytes_raw().hex() == cfg["public"])
        self.cfg, self.key = cfg, key
        self.db = sqlite3.connect(cfg["db"])
        self.db.executescript("""
        PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS state(binding TEXT PRIMARY KEY, cursor INTEGER);
        CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY, parent TEXT, expiry INTEGER, signed TEXT);
        CREATE INDEX IF NOT EXISTS by_parent ON receipts(parent);
        CREATE INDEX IF NOT EXISTS by_expiry ON receipts(expiry);
        """)
        binding = digest([scope(cfg), cfg["public"]])
        start = cfg["startCursor"]
        require(type(start) is int and start >= -1)
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO state VALUES(?,?)", (binding, start))
            require(
                self.db.execute("SELECT binding FROM state").fetchall() == [(binding,)]
            )

    @property
    def cursor(self):
        return self.db.execute("SELECT cursor FROM state").fetchone()[0]

    def purge(self, now):
        with self.db:
            self.db.execute("DELETE FROM receipts WHERE expiry<=?", (now,))

    def ingest(self, event, now):
        require(
            event["spaceId"] == self.cfg["space"]
            and event["threadId"] == self.cfg["thread"]
        )
        if event["type"] == "heartbeat":
            return
        seq = event["seq"]
        require(type(seq) is int and seq >= 0)
        if seq <= self.cursor:
            return
        with self.db:
            self.db.execute("UPDATE state SET cursor=?", (seq,))
            kind = event["type"]
            if kind == "thread.cleared":
                self.db.execute("DELETE FROM receipts")
                return
            if not kind.startswith("thread.message."):
                return
            p = event["payload"]
            mid = p["messageId"]
            require(re.fullmatch(ID, mid))
            if kind != "thread.message.created":
                self.db.execute(
                    """WITH RECURSIVE affected(id) AS (
                    SELECT ? UNION SELECT receipts.id FROM receipts JOIN affected ON parent=affected.id)
                    DELETE FROM receipts WHERE id IN affected""",
                    (mid,),
                )
                return
            if (
                p.get("role") != "user"
                or p.get("botId") is not None
                or (p.get("author") or {}).get("id") != self.cfg["subject"]
            ):
                return
            text_hash = content_digest(p, self.cfg.get("digestFeed") is True)
            if text_hash is None:
                return
            stamp = datetime.fromisoformat(event["createdAt"])
            require(stamp.tzinfo is not None)
            created = int(stamp.timestamp())
            require(created <= now + 30)
            if created + TTL <= now:
                return
            parent = p.get("replyToMessageId")
            require(parent is None or (re.fullmatch(ID, parent) and parent != mid))
            body = {
                "scope": scope(self.cfg),
                "messageId": mid,
                "replyTo": parent or "",
                "textSha256": text_hash,
                "created": created,
                "seq": seq,
            }
            self.db.execute(
                "INSERT INTO receipts VALUES(?,?,?,?)",
                (mid, parent, created + TTL, json.dumps(seal(self.key, DOMAIN, body))),
            )


class SpaceIndex:
    """Only the authenticated listener may add routes, after a committed snapshot."""

    def __init__(self):
        self.routes = {}

    def received(self, body, now):
        # One writer on the receiver loop. Publish immutable sets in one swap.
        routes = {
            key: value
            for key, value in self.routes.items()
            if now - value[0] <= FRESHNESS
        }
        routes[body["scope"]] = (
            body["issued"],
            body["group"],
            body["thread"],
            frozenset(
                r["body"]["messageId"]
                for r in body["receipts"]
                if r["body"]["created"] + TTL > now
            ),
        )
        self.routes = routes

    def find(self, cfg, mid, now):
        matches = [
            (key, group, thread)
            for key, (issued, group, thread, ids) in self.routes.items()
            if -30 <= now - issued <= FRESHNESS and mid in ids
        ]
        require(len(matches) == 1)
        key, group, thread = matches[0]
        bound = cfg | {"group": group, "thread": thread, "replica": True}
        require(scope(bound) == key)
        return bound | {"db": str(Path(cfg["directory"]) / (key + ".db"))}


def verify(cfg, args, now):
    if "sources" in cfg:
        args = args.copy()
        name = args.pop("source", None)
        require(isinstance(name, str) and name in cfg["sources"])
        return verify(cfg["sources"][name], args, now) | {"source": name}
    require(set(args) == {"messageId", "replyTo", "textSha256"})
    if "index" in cfg:
        require(not {"db", "group", "thread"} & cfg.keys())
        cfg = cfg["index"].find(cfg, args["messageId"], now)
        require(not Path(cfg["db"]).is_symlink())
    uri = Path(cfg["db"]).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("BEGIN")
        if cfg.get("replica"):
            binding, issued = db.execute(
                "SELECT binding,issued FROM replica"
            ).fetchone()
            require(binding == digest([scope(cfg), cfg["public"]]))
            require(-30 <= now - issued <= FRESHNESS)
        row = db.execute(
            "SELECT signed FROM receipts WHERE id=?", (args["messageId"],)
        ).fetchone()
    require(row is not None)
    body = check(
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public"])),
        DOMAIN,
        json.loads(row[0]),
    )
    require(body["scope"] == scope(cfg) and all(body[k] == v for k, v in args.items()))
    require(body["created"] <= now < body["created"] + TTL)
    return {
        "observed": True,
        "origin": "account-only",
        "messageId": body["messageId"],
        "replyTo": body["replyTo"],
        "created": body["created"],
        "expires": body["created"] + TTL,
        "executionGranted": False,
        "humanPresenceProved": False,
    }


def server(cfg, *, allow_verify=True):
    from mcp import types
    from mcp.server.lowlevel import Server

    app = Server("ztatement-observations")
    fields = {
        "messageId": ID,
        "replyTo": "(?:" + ID + ")?",
        "textSha256": "[0-9a-f]{64}",
    }
    description = "Match a past account event by ID, replyTo (empty for root), and lowercase SHA-256 of the exact UTF-8 text. No action authority or live status."
    if "sources" in cfg:
        fields["source"] = ID
        description += " Supply the configured source ID. No cross-source lookup."

    @app.list_tools()
    async def tools():
        if not allow_verify:
            return []
        return [
            types.Tool(
                name="verify_observation",
                description=description,
                inputSchema={
                    "type": "object",
                    "properties": {
                        k: {"type": "string", "pattern": "^" + pattern + "$"}
                        for k, pattern in fields.items()
                    },
                    "required": list(fields),
                    "additionalProperties": False,
                },
            )
        ]

    @app.call_tool()
    async def call(name, arguments):
        try:
            require(allow_verify and name == "verify_observation")
            result = await asyncio.to_thread(verify, cfg, arguments, int(time.time()))
            return [types.TextContent(type="text", text=json.dumps(result))]
        except Exception:  # noqa: BLE001 - keep event data out of errors
            return types.CallToolResult(
                isError=True, content=[types.TextContent(type="text", text="DENIED")]
            )

    return app


async def collect(cfg):
    path = Path(cfg["key"])
    require(
        path.is_absolute()
        and path.is_file()
        and not path.is_symlink()
        and not path.stat().st_mode & 0o077
    )
    require("startCursor" not in cfg and cfg["collector"] != cfg["subject"])
    store = Store(
        cfg | {"startCursor": int(sys.argv[2])},
        Ed25519PrivateKey.from_private_bytes(path.read_bytes()),
    )
    reader = asyncio.StreamReader(limit=1048576)
    await asyncio.get_running_loop().connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer
    )
    try:
        while True:
            store.purge(int(time.time()))
            print(store.cursor, flush=True)
            while True:
                try:
                    line = await asyncio.wait_for(reader.readline(), 60)
                    break
                except TimeoutError:
                    store.purge(int(time.time()))
            if not line:
                return
            require(line.endswith(b"\n"))
            store.ingest(json.loads(line), int(time.time()))
    finally:
        store.db.close()


if __name__ == "__main__":
    os.umask(0o077)
    try:
        asyncio.run(collect(json.loads(Path(sys.argv[1]).read_bytes())))
    except Exception:  # noqa: BLE001 - keep event data out of errors
        sys.exit("Observation feed stopped")
