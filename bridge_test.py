"""Committed Rakazo projections and the pinned acceptance protocol, synthetic only."""

import asyncio
import json
import sys
import time
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from committed_source import CommittedSource, project_snapshot
from ct_signer import current
from source_test import row
from statements import check, digest, reference


def events(messages):
    snapshot = {}
    for seq, message in enumerate(messages, 1):
        message["seq"] = seq
        payload = {k: message[k] for k in ("seq", "blocks", "role", "replyToMessageId")}
        payload.update(messageId=message["id"], author={"id": "person"})
        event = {
            "spaceId": "test-space",
            "threadId": "room",
            "botId": "test-example-bot",
            "type": "thread.message.created",
            "payload": deepcopy(payload),
        }
        snapshot[message["id"]] = (message, [event])
    return snapshot


def fixture_records(snapshot):
    bundle = []
    for record, history in deepcopy(snapshot).values():
        record.pop("original")
        record.pop("deleted")
        record["clientNonce"] = str(uuid4())
        record["createdAt"] = (
            datetime.fromtimestamp(record["createdAt"], UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        bundle.append(
            {"message": record, "history": history, "complete": True, "active": True}
        )

    return bundle


async def run(root):
    now = int(time.time())
    key = Ed25519PrivateKey.generate()
    snapshot = events(
        [row("plan", "Exact plan", now), row("m", " Verify only.\n", now, "plan")]
    )

    bundle = fixture_records(snapshot)

    def project(records):
        return project_snapshot(records, "m")

    projected = project(bundle)
    assert projected["m"][0]["createdAt"] == now
    assert projected["plan"][0]["original"] is True
    for index in (0, 1):
        for field, value in (
            ("complete", False),
            ("active", False),
            ("history", []),
            (
                "history",
                bundle[index]["history"] + [{"type": "thread.message.updated"}],
            ),
            ("createdAt", "2026-01-01"),
            ("clientNonce", "api:x"),
            ("clientNonce", "messaging:relay"),
            ("clientNonce", None),
        ):
            invalid = deepcopy(bundle)
            target = (
                invalid[index] if field in invalid[index] else invalid[index]["message"]
            )
            target[field] = value
            try:
                project(invalid)
            except ValueError:
                continue
            raise AssertionError(field)
    print(
        "PASS scoped Rakazo projection, UTC, web nonce, missing history, restored edit, inactive row"
    )
    snapshot = projected
    state = deepcopy(snapshot)

    def read(space, thread, mid):
        assert (space, thread, mid) == ("test-space", "room", "m")
        return deepcopy(state)

    bridge = CommittedSource(
        read, key, "test-space", "room", "test-example-bot", "person", "lab-t3", "m"
    )
    body = check(key.public_key(), "source", bridge.proof())
    assert (
        body["text"] == " Verify only.\n"
        and body["context"]["origin"] == "account-only"
    )
    assert body["context"]["replyTo"] == "plan"
    path = str(root / "current.sock")

    async def probe():
        return await asyncio.to_thread(
            current, path, key.public_key(), reference(body), digest(body)
        )

    async with await asyncio.start_unix_server(bridge.respond, path):
        assert await probe()
        for mid in ("m", "plan"):
            for field, value in (
                ("spaceId", "other"),
                ("threadId", "other"),
                ("botId", "other"),
                ("type", "thread.message.updated"),
            ):
                state = deepcopy(snapshot)
                state[mid][1][0][field] = value
                assert not await probe(), field
            for field, value in (
                ("messageId", "other"),
                ("seq", 7),
                ("blocks", []),
                ("author", {"id": "other"}),
                ("replyToMessageId", "other"),
                ("replyQuote", "partial"),
            ):
                state = deepcopy(snapshot)
                state[mid][1][0]["payload"][field] = value
                assert not await probe(), field
            for change in (
                {"clientNonce": "api:x"},
                {"deleted": True},
                {"original": False},
                {"blocks": [{"kind": "text", "text": "changed"}]},
            ):
                state = deepcopy(snapshot)
                state[mid][0].update(change)
                assert not await probe(), change
            state = deepcopy(snapshot)
            state[mid][1].append(state[mid][1][0])
            assert not await probe()
            state = deepcopy(snapshot)
            del state[mid]
            assert not await probe()
        state = deepcopy(snapshot)
        del state["m"][0]["clientNonce"]
        assert not await probe()
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(
            json.dumps(
                {
                    "challenge": "0" * 64,
                    "ref": reference(body),
                    "sid": digest(body),
                    "active": True,
                }
            ).encode()
            + b"\n"
        )
        await writer.drain()
        assert await reader.read() == b""
        writer.close()
        await writer.wait_closed()
    print(
        "PASS committed event / message, parent, Space, bot, missing nonce, source socket, invalid query"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        asyncio.run(run(Path(tmp)))
