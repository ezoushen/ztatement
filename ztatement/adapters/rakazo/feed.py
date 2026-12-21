"""Validate authoritative group metadata and interpret the ordered event feed."""

import re
from datetime import datetime
from hashlib import sha256

from ztatement.statements import require

ID = r"[a-zA-Z0-9_-]{1,192}"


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


class Feed:
    @staticmethod
    def groups(request):
        return request({"op": "groups"})

    @staticmethod
    def head(row):
        return row["cursor"]

    @staticmethod
    def events(cfg, row, request, thread, after, head):
        while after < head:
            page = request(
                {
                    "op": "batch",
                    "thread": thread,
                    "group": row["groupId"],
                    "after": after,
                    "through": head,
                }
            )
            through = page["cursor"]
            require(type(through) is int and after < through <= head)
            last = after
            for event in page["events"]:
                require(type(event["seq"]) is int and last < event["seq"] <= through)
                last = event["seq"]
                yield event
            if last < through:
                yield {
                    "spaceId": cfg["space"],
                    "threadId": thread,
                    "seq": through,
                    "type": "skip",
                }
            after = through

    @staticmethod
    def route(cfg, row):
        require(
            row["spaceId"] == cfg["space"]
            and row["memberUserId"] is None
            and row["botId"] is None
            and isinstance(row["groupId"], str)
            and re.fullmatch(ID, row["groupId"])
        )
        return {"group": row["groupId"], "thread": row["threadId"]}

    @staticmethod
    def start(row, activated, now):
        created = row["threadCreatedAt"]
        require(
            type(activated) is int
            and type(created) is int
            and 0 < activated <= now
            and 0 < created <= now
        )
        # The origin filters private creations before decryption. Start from the
        # grant boundary even if the first post arrived before our first poll.
        direct = re.fullmatch(r"dm_[a-f0-9]{64}", row["groupId"]) is not None
        require(direct == ("directFrom" in row))
        if direct:
            require(
                type(row["directFrom"]) is int and activated < row["directFrom"] <= now
            )
        start = -1 if direct or created > activated else row["cursor"]
        return start, direct

    @staticmethod
    def check_event(event, row, activated, direct):
        require(event["seq"] <= row["cursor"])
        created = row["threadCreatedAt"]
        if created > activated and event["type"] != "skip":
            stamp = datetime.fromisoformat(event["createdAt"])
            require(stamp.tzinfo is not None and stamp.timestamp() >= created)
        if direct and event["type"] == "thread.message.created":
            stamp = datetime.fromisoformat(event["createdAt"])
            require(stamp.tzinfo is not None and stamp.timestamp() >= row["directFrom"])

    @staticmethod
    def sequence(event, cfg):
        require(event["spaceId"] == cfg["space"] and event["threadId"] == cfg["thread"])
        if event["type"] == "heartbeat":
            return
        seq = event["seq"]
        require(type(seq) is int and seq >= 0)
        return seq

    @staticmethod
    def change(event, cfg):
        kind = event["type"]
        if kind == "thread.cleared":
            return "clear", None, None
        if not kind.startswith("thread.message."):
            return "skip", None, None
        p = event["payload"]
        mid = p["messageId"]
        require(re.fullmatch(ID, mid))
        if kind != "thread.message.created":
            return "invalidate", mid, None
        if (
            p.get("role") != "user"
            or p.get("botId") is not None
            or (p.get("author") or {}).get("id") != cfg["subject"]
        ):
            return "skip", None, None
        text_hash = content_digest(p, cfg.get("digestFeed") is True)
        if text_hash is None:
            return "skip", None, None
        stamp = datetime.fromisoformat(event["createdAt"])
        require(stamp.tzinfo is not None)
        created = int(stamp.timestamp())
        return "create", mid, (created, p.get("replyToMessageId"), text_hash)
