"""Synthetic source records and their corresponding event history."""

from copy import deepcopy
from datetime import UTC, datetime
from uuid import uuid4


def row(mid, text, now, parent=None):
    return {
        "id": mid,
        "threadId": "room",
        "role": "user",
        "authorUserId": "person",
        "botId": None,
        "clientNonce": None,
        "replyToMessageId": parent,
        "original": True,
        "deleted": False,
        "createdAt": now,
        "blocks": [{"kind": "text", "text": text}],
        "replyQuote": None,
        "replyQuotes": None,
    }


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
