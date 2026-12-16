"""One bounded local request per process. No caller-selected record or credential."""

import json
import os
import re
import socket
import stat
import sys
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ztatement.source.committed_source import CommittedSource, project_snapshot
from ztatement.statements import require

AUDIENCE = "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001"


def fetch(path, scope, mode):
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


def handle(config, query):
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
        private = Path(config["key"])
        info = private.lstat()
        require(
            private.is_absolute()
            and stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o077
        )
        key = Ed25519PrivateKey.from_private_bytes(private.read_bytes())
        require(key.public_key().public_bytes_raw().hex() == config["source"])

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
