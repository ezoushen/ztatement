"""One bounded local request per process. No caller-selected record or credential."""

import json
import os
import re
import socket
import sqlite3
import stat
import sys
from hashlib import sha256
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.source.committed_source import CommittedSource, project_snapshot
from ztatement.statements import reference, require, seal

AUDIENCE = "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001"
ID = "[A-Za-z0-9_-]{1,192}"


def fetch(path, scope, mode, locator=None):
    endpoint = Path(path)
    info = endpoint.lstat()
    require(endpoint.is_absolute() and stat.S_ISSOCK(info.st_mode))
    require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o007)
    folder = endpoint.parent.lstat()
    require(
        stat.S_ISDIR(folder.st_mode)
        and folder.st_uid in (0, os.geteuid())
        and not folder.st_mode & 0o022
    )
    challenge = token_hex(32)
    query = {"scope": scope, "mode": mode, "challenge": challenge}
    if locator is not None:
        query["locator"] = locator
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(1.5)
        channel.connect(path)
        channel.sendall(json.dumps(query).encode() + b"\n")
        with channel.makefile("rb") as stream:
            line = stream.readline(1048576)
    require(line.endswith(b"\n"))
    response = json.loads(line)
    require(
        set(response) == {"challenge", "records"} and response["challenge"] == challenge
    )
    return response["records"]


def source_key(config):
    private = Path(config["key"])
    info = private.lstat()
    require(
        private.is_absolute()
        and stat.S_ISREG(info.st_mode)
        and not info.st_mode & 0o077
    )
    key = Ed25519PrivateKey.from_private_bytes(private.read_bytes())
    require(key.public_key().public_bytes_raw().hex() == config["source"])
    return key


def handle_cards(config, query):
    """Find the scoped bot's root card by its text digest and sign the first direct reply to it.

    The index maps each signed ref to its card and reply so that status re-reads exactly that pair.
    A null group scopes the account's direct thread with the bot.
    """
    scope = config["scope"]
    require(set(scope) == {"space", "group", "thread", "subject", "bot"})
    require(
        all(
            isinstance(v, str) and re.fullmatch(ID, v)
            for k, v in scope.items()
            if k != "group" or v is not None
        )
    )
    index = Path(config["index"])
    require(index.is_absolute() and type(query) is dict)
    lookup = set(query) == {"op", "digest", "after", "before"} and query["op"] == "card"
    if lookup:
        after, before = query["after"], query["before"]
        require(type(query["digest"]) is str)
        require(re.fullmatch("[0-9a-f]{64}", query["digest"]))
        require(type(after) is int and type(before) is int)
        require(0 < after < before <= after + 3600)
    else:
        require(set(query) == {"sid", "ref", "challenge"})
        require(
            all(
                isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
                for v in query.values()
            )
        )
    key = source_key(config)

    def bridge(parent, reply, records=None):
        def read(space, thread, mid):
            locator = {"parent": parent, "reply": reply}
            if records is None:
                found = fetch(config["provider"], scope, "card", locator)
            else:
                found = records
            snapshot = project_snapshot(found, reply)
            card, child = snapshot[parent][0], snapshot[reply][0]
            require(card["replyToMessageId"] is None)
            require(child["replyToMessageId"] == parent and child["seq"] > card["seq"])
            return snapshot

        return CommittedSource(
            read,
            key,
            scope["space"],
            scope["thread"],
            scope["bot"],
            scope["subject"],
            AUDIENCE,
            reply,
            cards=True,
        )

    db = sqlite3.connect(index, isolation_level=None)
    try:
        db.execute(
            "CREATE TABLE IF NOT EXISTS refs(ref TEXT PRIMARY KEY, parent TEXT NOT NULL, reply TEXT NOT NULL)"
        )
        indexed = "SELECT parent, reply FROM refs WHERE ref=?"
        if lookup:
            window = {k: query[k] for k in ("digest", "after", "before")}
            records = fetch(config["provider"], scope, "lookup", window)
            require(type(records) is list and len(records) == 2)
            pair = tuple(record["message"]["id"] for record in records)
            require(all(isinstance(v, str) and re.fullmatch(ID, v) for v in pair))
            require(pair[0] != pair[1])
            messages = bridge(*pair, records).messages()
            proof, card = messages.proof(pair[1]), messages.card(pair[0])
            require(sha256(card["text"].encode()).hexdigest() == query["digest"])
            require(after <= card["issued"] < before)
            ref = reference(proof["body"])
            db.execute("INSERT OR IGNORE INTO refs VALUES(?,?,?)", (ref, *pair))
            require(db.execute(indexed, (ref,)).fetchone() == pair)
            return {"source": proof, "card": card}
        found = db.execute(indexed, (query["ref"],)).fetchone()
        if found is None:
            return seal(key, "current", query | {"active": False})
        return bridge(*found).status(query)
    finally:
        db.close()


def handle(config, query):
    if config.get("cards") is True:
        return handle_cards(config, query)
    scope = config["scope"]
    require(
        set(scope) == {"space", "group", "thread", "subject", "bot", "parent", "reply"}
    )
    parent, reply = scope["parent"], scope["reply"]
    require(
        all(
            isinstance(v, str) and re.fullmatch("[A-Za-z0-9_-]{1,192}", v)
            for k, v in scope.items()
            if k != "reply" or v is not None
        )
    )
    require(reply != parent)
    inspect = query == {"op": "parent"}
    key = None
    if not inspect:
        require(reply is not None)
        require(
            query == {"op": "proofs"}
            or (type(query) is dict and set(query) == {"sid", "ref", "challenge"})
        )
        key = source_key(config)

    def read(space, thread, mid):
        records = fetch(config["provider"], scope, "parent" if inspect else "reply")
        snapshot = project_snapshot(records, mid)
        plan = snapshot[parent][0]
        require(plan["replyToMessageId"] is None)
        require(plan["blocks"] == [{"kind": "text", "text": config["expectedText"]}])
        if not inspect:
            child = snapshot[reply][0]
            require(child["replyToMessageId"] == parent and child["seq"] > plan["seq"])
        return snapshot

    bridge = CommittedSource(
        read,
        key,
        scope["space"],
        scope["thread"],
        scope["bot"],
        scope["subject"],
        AUDIENCE,
        parent if inspect else reply,
    )
    if inspect:
        inspected = bridge.messages().body(parent)
        return {
            "matched": True,
            "origin": inspected["context"]["origin"],
            "humanPresenceProved": False,
            "executionGranted": False,
        }
    if query == {"op": "proofs"}:
        messages = bridge.messages()
        return {"source": messages.proof(reply), "parent": messages.proof(parent)}
    return bridge.status(query)


if __name__ == "__main__":
    try:
        line = sys.stdin.buffer.readline(512)
        require(line.endswith(b"\n"))
        result = handle(json.loads(Path(sys.argv[1]).read_text()), json.loads(line))
        print(json.dumps(result, separators=(",", ":")))
    except Exception:  # noqa: BLE001 - no record content or filesystem diagnostics
        print('{"error":"UNAVAILABLE_OR_DENIED"}')
