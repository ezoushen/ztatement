"""Host-side adapter for one independently selected Rakazo message."""

import asyncio
import json
import re
from datetime import datetime

from .source_adapter import RakazoSource
from ztatement.statements import digest, reference, require, seal


def project_snapshot(records, mid):
    """Authorized host only. Each history covers all message lifecycle events."""
    snapshot = {}
    for entry in records:
        require(entry["complete"] is True and entry["active"] is True)
        row = entry["message"]
        (created,) = entry["history"]
        require(created["type"] == "thread.message.created")
        require(row["id"] not in snapshot)
        require("apiAuthorized" not in row)
        nonce = row["clientNonce"]
        api = entry.get("apiAuthorized", False)
        if row["role"] == "bot":
            # A bot card is only a parent; bots post without API delegation.
            require(api is False and (nonce is None or isinstance(nonce, str)))
        else:
            require(
                type(api) is bool
                and isinstance(nonce, str)
                and nonce.startswith("api:") == api
            )
            require(
                re.fullmatch(
                    r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}",
                    nonce.removeprefix("api:"),
                )
            )
        stamp = row["createdAt"]
        require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", stamp))
        seconds = int(datetime.fromisoformat(stamp).timestamp())
        snapshot[row["id"]] = (
            row
            | {
                "apiAuthorized": api,
                "createdAt": seconds,
                "original": True,
                "deleted": False,
            },
            [created],
        )
    parent = snapshot[mid][0]["replyToMessageId"]
    require(set(snapshot) == ({mid} if parent is None else {mid, parent}))
    return snapshot


class CommittedSource:
    """Read one consistent, authenticated snapshot per operation, including its parent."""

    def __init__(
        self, read, key, space, thread, bot, subject, audience, mid, cards=False
    ):
        self.read, self.key, self.cards = read, key, cards
        self.space, self.thread, self.bot = space, thread, bot
        self.subject, self.audience, self.mid = subject, audience, mid

    def messages(self):
        snapshot = self.read(self.space, self.thread, self.mid)

        def original(mid):
            row, events = snapshot[mid]
            (event,) = events
            require(event["spaceId"] == self.space and event["threadId"] == self.thread)
            require(
                event["botId"] == self.bot and event["type"] == "thread.message.created"
            )
            payload = event["payload"]
            require(payload["messageId"] == mid)
            if row["role"] == "bot":
                require(self.cards and "author" not in payload)
            else:
                require(payload["author"]["id"] == self.subject)
            require(
                type(row["seq"]) is int
                and row["seq"] >= 0
                and type(payload["seq"]) is int
            )
            require(all(payload[k] == row[k] for k in ("seq", "role", "blocks")))
            require(
                all(
                    payload.get(k) == row[k]
                    for k in ("replyToMessageId", "replyQuote", "replyQuotes")
                )
            )
            if self.cards:
                # An ordinary reply quotes the server's preview of its parent; a picked passage differs.
                preview = payload.get("replyPreview")
                if row["replyToMessageId"] is None:
                    require("replyPreview" not in payload)
                elif row["replyQuote"] is not None:
                    require(
                        type(row["replyQuote"]) is str
                        and row["replyQuote"]
                        and type(preview) is dict
                        and row["replyQuote"] == preview.get("text")
                    )
                    row = row | {"replyQuote": None}
            return row

        return RakazoSource(
            original,
            self.key,
            self.space,
            self.subject,
            self.thread,
            self.audience,
            card_bot=self.bot if self.cards else None,
        )

    def proof(self):
        return self.messages().proof(self.mid)

    def status(self, query):
        require(type(query) is dict and set(query) == {"ref", "sid", "challenge"})
        require(all(re.fullmatch("[0-9a-f]{64}", v) for v in query.values()))
        try:
            body = self.proof()["body"]
            active = reference(body) == query["ref"] and digest(body) == query["sid"]
        except (KeyError, TypeError, ValueError):
            active = False
        return seal(self.key, "current", query | {"active": active})

    async def respond(self, reader, writer):
        try:
            async with asyncio.timeout(2):
                line = await reader.readuntil(b"\n")
                require(len(line) <= 512)
                reply = await asyncio.to_thread(self.status, json.loads(line))
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
        except Exception:  # noqa: BLE001 - never disclose source data or transport failures
            return
        finally:
            writer.close()


def project_pair(found, parent, reply):
    snapshot = project_snapshot(found, reply)
    card, child = snapshot[parent][0], snapshot[reply][0]
    require(card["replyToMessageId"] is None)
    require(child["replyToMessageId"] == parent and child["seq"] > card["seq"])
    return snapshot


def project_plan(records, mid, parent, reply, expected, inspect):
    snapshot = project_snapshot(records, mid)
    plan = snapshot[parent][0]
    require(plan["replyToMessageId"] is None)
    require(plan["blocks"] == [{"kind": "text", "text": expected}])
    if not inspect:
        child = snapshot[reply][0]
        require(child["replyToMessageId"] == parent and child["seq"] > plan["seq"])
    return snapshot
