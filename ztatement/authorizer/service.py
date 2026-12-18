"""Bind one verified account-only Rakazo reply to one exact zloop request. Holds no signing keys.

zloop opens a request and later takes the decision. ZoZo only relays: it fetches the card text, posts it
in Rakazo, reports the card and names the owner's reply. The reply becomes a statement through the
ztatement source and signer, and the pinned verifier checks it. Every failure denies; ZoZo can only delay.
"""

import asyncio
import json
import re
import secrets
import sqlite3
import time
from datetime import UTC, datetime

from ztatement.source.source_adapter import card_body
from ztatement.statements import digest

APPROVE = "核准"
FIELDS = ("zloop_run", "action", "card", "revision", "target")
MAX_TTL = 3600
CHAIN_SECONDS = 60
# Rakazo truncates a bot message_user post past 500 UTF-16 units; a cut card never matches.
CARD_MAX = 500
ID = "[A-Za-z0-9_-]{1,192}"
FIELD = "[^\x00-\x1f\x7f]{1,256}"
STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z"


class Denied(Exception):
    pass


def card_text(request):
    expires = datetime.fromtimestamp(request["expires_at"], UTC).strftime(
        "%Y-%m-%d %H:%M:%SZ"
    )
    return "\n".join(
        [
            "zloop 授權請求",
            f"動作: {request['action']}",
            f"目標: {request['target']}",
            f"zloop run: {request['zloop_run']}",
            f"卡片: {request['card']}",
            f"版本: {request['revision']}",
            f"期限: {expires}",
            f"編號: {request['id']}",
            f"回覆「{APPROVE}」即授權這一個動作；其他回覆一律不算。",
        ]
    )


async def _stage(reason, pending):
    try:
        return await pending
    except Exception:  # noqa: BLE001 - any refusal or outage at this hop denies
        raise Denied(reason) from None


class Authorizer:
    """scope: issuer, conversation, audience and bot of the card. chain: proofs, sign, status, verifier."""

    def __init__(self, path, scope, chain, clock=time.time):
        self.scope, self.chain, self.clock = scope, chain, clock
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, request TEXT NOT NULL, "
            "card_id TEXT, card_created INTEGER, state TEXT NOT NULL, sid TEXT UNIQUE)"
        )

    def _load(self, rid):
        if not (isinstance(rid, str) and re.fullmatch("[0-9a-f]{32}", rid)):
            raise Denied("unknown request")
        row = self.db.execute(
            "SELECT request, card_id, card_created, state, sid FROM requests WHERE id=?",
            (rid,),
        ).fetchone()
        if row is None:
            raise Denied("unknown request")
        return json.loads(row[0]), row[1], row[2], row[3], row[4]

    def _live(self, request):
        if self.clock() >= request["expires_at"]:
            raise Denied("request expired")

    def _transition(self, rid, before, after, **values):
        sets = ", ".join(["state=?"] + [f"{k}=?" for k in values])
        try:
            changed = self.db.execute(
                f"UPDATE requests SET {sets} WHERE id=? AND state=?",
                (after, *values.values(), rid, before),
            ).rowcount
        except sqlite3.IntegrityError:
            raise Denied("statement already used") from None
        if changed != 1:
            raise Denied(f"request is not {before}")

    # zloop: direct, never through a model
    def open(self, ttl, **fields):
        if set(fields) != set(FIELDS) or not all(
            isinstance(fields[k], str) and re.fullmatch(FIELD, fields[k])
            for k in FIELDS
        ):
            raise Denied("request fields invalid")
        if type(ttl) is not int or not 0 < ttl <= MAX_TTL:
            raise Denied("ttl invalid")
        now = int(self.clock())
        request = dict(
            fields, id=secrets.token_hex(16), issued_at=now, expires_at=now + ttl
        )
        if len(card_text(request).encode("utf-16-le")) // 2 > CARD_MAX:
            raise Denied("card text too long")
        self.db.execute(
            "INSERT INTO requests (id, request, state) VALUES (?, ?, 'open')",
            (request["id"], json.dumps(request, sort_keys=True)),
        )
        return request

    def decision(self, request, **expected):
        stored, _, _, state, sid = self._load(request)
        self._live(stored)
        if state in ("open", "posted"):
            return {"state": "pending", "request": request}
        if state != "approved":
            raise Denied(f"request is {state}")
        if set(expected) != set(FIELDS) or any(
            stored[k] != expected[k] for k in FIELDS
        ):
            raise Denied("action, run, card, revision or target changed")
        self._transition(request, "approved", "consumed")
        return {
            "state": "approved",
            "request": request,
            "statement": sid,
            "origin": "account-only",
            "humanPresenceProved": False,
            **{k: stored[k] for k in FIELDS},
        }

    # ZoZo: an untrusted relay
    def card(self, request):
        stored, _, _, state, _ = self._load(request)
        self._live(stored)
        if state != "open":
            raise Denied(f"request is {state}")
        return {"request": request, "text": card_text(stored)}

    def posted(self, request, message, created):
        stored = self._load(request)[0]
        self._live(stored)
        if not (isinstance(message, str) and re.fullmatch(ID, message)):
            raise Denied("card id invalid")
        if not (isinstance(created, str) and re.fullmatch(STAMP, created)):
            raise Denied("card time invalid")
        seconds = int(datetime.fromisoformat(created).timestamp())
        self._transition(
            request, "open", "posted", card_id=message, card_created=seconds
        )
        return {"state": "posted", "request": request}

    async def submit(self, request, reply):
        stored, card_id, card_created, state, _ = self._load(request)
        if state != "posted":
            raise Denied(f"request is {state}")
        self._live(stored)
        if not (isinstance(reply, str) and re.fullmatch(ID, reply)) or reply == card_id:
            raise Denied("reply id invalid")
        try:
            async with asyncio.timeout(CHAIN_SECONDS):
                statement, checked, live = await self._statement(card_id, reply)
        except TimeoutError:
            raise Denied("statement chain timed out") from None
        body = statement["body"]["source"]["body"]
        sid = checked["sid"]
        if digest(body) != sid or live["sid"] != sid or live["active"] is not True:
            raise Denied("verification mismatch")
        if (
            live["origin"] != "account-only"
            or body["context"]["origin"] != "account-only"
        ):
            raise Denied("not an account-only reply")
        if body["id"] != reply:
            raise Denied("statement is not for the named reply")
        if body["text"] != APPROVE:
            raise Denied("reply is not the approval phrase")
        row = {
            "role": "bot",
            "botId": self.scope["bot"],
            "authorUserId": None,
            "clientNonce": None,
            "threadId": self.scope["conversation"],
            "id": card_id,
            "text": card_text(stored),
            "createdAt": card_created,
            "original": True,
            "deleted": False,
            "replyToMessageId": None,
        }
        expected = card_body(
            row,
            bot=self.scope["bot"],
            **{k: self.scope[k] for k in ("issuer", "conversation", "audience")},
        )
        context = body["context"]
        if context.get("replyTo") != card_id or context.get("parentDigest") != digest(
            expected
        ):
            raise Denied("reply is not to this request's card")
        if not (
            stored["issued_at"] <= card_created <= body["issued"] < stored["expires_at"]
        ):
            raise Denied("reply outside the request window")
        if not body["issued"] <= int(self.clock()) < body["expires"]:
            raise Denied("statement outside its 300 s window")
        self._live(stored)
        self._transition(request, "posted", "approved", sid=sid)
        return {"state": "approved", "request": request}

    async def _statement(self, card_id, reply):
        chain = self.chain
        proof = await _stage("source refused", chain.proofs(card_id, reply))
        statement = await _stage("signer refused", chain.sign(proof))
        try:
            async with chain.verifier() as verify:
                checked = await _stage(
                    "verify_statement refused",
                    verify("verify_statement", statement=statement),
                )
                status = await _stage(
                    "signer status unavailable",
                    chain.status(checked["sid"], checked["challenge"]),
                )
                live = await _stage(
                    "verify_status refused", verify("verify_status", status=status)
                )
        except Denied:
            raise
        except Exception:  # noqa: BLE001 - a verifier that cannot start or answer denies
            raise Denied("verifier unavailable") from None
        return statement, checked, live
