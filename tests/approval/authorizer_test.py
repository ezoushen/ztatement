"""Card authorization matrix with synthetic Rakazo rows and disposable keys.

zloop open -> Rakazo webhook -> ZoZo posts the card -> the owner's first direct reply -> ZoZo submits the
request and the card text -> card-mode source lookup with ref index -> account-only signer -> pinned
verifier (project_verify.py subprocess) -> authorizer -> zloop decision with a live re-check. The last
phase runs the production chain: webhook over HTTPS, mTLS source relay, socket-activated signer process,
verifier subprocess and the HTTPS MCP edge with two roles.
"""

import asyncio
import itertools
import json
import re
import socket
import sqlite3
import ssl
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, redirect_stderr
from datetime import UTC, datetime
from hashlib import sha256
from io import StringIO
from pathlib import Path
from secrets import token_hex, token_urlsafe
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.e2e.central_test import activation
from tests.support.https import certificate, client, https
from tests.support.sources import fixture
from ztatement.approval.ct_signer import AccountOnlySigner, load_service
from ztatement.authorizer.server import Chain, build
from ztatement.authorizer.service import Authorizer, Denied, card_text
from ztatement.runtime.watcher_runtime import publish, receiver_app
from ztatement.source.source_reader import AUDIENCE, handle
from ztatement.source.source_relay import serve_current, serve_source
from ztatement.statements import Signer, check, digest, require, seal

SPACE, THREAD, SUBJECT, BOT = "test-space", "room", "person", "zozo"
SCOPE = {
    "space": SPACE,
    "group": None,
    "thread": THREAD,
    "subject": SUBJECT,
    "bot": BOT,
}
CARD_SCOPE = {"issuer": SPACE, "conversation": THREAD, "audience": AUDIENCE, "bot": BOT}
REQUEST = {
    "zloop_run": "zloop-run-0000",
    "action": "phase-advance",
    "card": "/cards/demo/card.md",
    "revision": "rev-0007",
    "target": "demo.preview",
}
EFFORTS = {"dispatch_effort": "high", "review_effort": "low"}
MISMATCH = "reply is not to this request's card"
DIFFERS = "card text differs from the request"
RUNS = itertools.count(1)
results = []


def report(label, got, want):
    results.append(got == want)
    print(f"{'PASS' if got == want else 'FAIL'} {label} ({got})")


def iso(seconds):
    stamp = datetime.fromtimestamp(seconds, UTC).isoformat(timespec="milliseconds")
    return stamp.replace("+00:00", "Z")


def excerpt(text):
    """Rakazo's reply preview text: the first nonblank trimmed line, capped at 280."""
    lines = (line.strip() for line in text.replace("\r\n", "\n").split("\n"))
    return next((line for line in lines if line), "")[:280]


class World:
    """Committed Rakazo rows and creation events in their stored shape.

    The card is a bot `message_user` post: one text block, a `user-progress:` nonce and no reply
    fields. A UI reply carries the server's automatic quote of the card (`replyQuote` equal to
    `replyPreview.text`), the author and the run ids. `callId` exists only for `call:` nonces.
    """

    def __init__(self):
        self.records, self.seq = {}, 0
        self.bots = {
            BOT
        }  # whose root messages lookup returns; a faulty host may return others

    def post(
        self, mid, text, created, *, parent=None, bot=None, api=False, quote=True,
        payload=None, **message,
    ):  # fmt: skip
        self.seq += 1
        if bot:
            run = "run-" + uuid.uuid4().hex[:12]
            nonce = f"user-progress:{run}:0:{int(time.time() * 1000):x}:{uuid.uuid4().hex[:8]}"
        else:
            nonce = ("api:" if api else "") + str(uuid.uuid4())
        preview = None
        if parent is not None and not bot and quote:
            replied = self.records[parent]["message"]
            preview = {
                "role": replied["role"],
                "text": excerpt(replied["blocks"][0]["text"]),
            }
            if replied["botId"]:
                preview["botId"] = replied["botId"]
            else:
                preview["author"] = {"id": replied["authorUserId"], "name": "Person"}
        row = {
            "id": mid,
            "threadId": THREAD,
            "seq": self.seq,
            "role": "bot" if bot else "user",
            "blocks": [{"kind": "text", "text": text}],
            "botId": bot,
            "authorUserId": None if bot else SUBJECT,
            "clientNonce": nonce,
            "replyToMessageId": parent,
            "replyQuote": preview["text"] if preview else None,
            "replyQuotes": None,
            "createdAt": iso(created),
        } | message
        stored = {k: row[k] for k in ("seq", "role", "blocks")} | {"messageId": mid}
        for k in ("replyToMessageId", "replyQuote", "replyQuotes"):
            if row[k] is not None:
                stored[k] = row[k]
        if row["role"] == "user":
            stored["author"] = {"id": row["authorUserId"], "name": "Person"}
            stored["runIds"] = ["run-" + uuid.uuid4().hex[:12]]
        if preview is not None:
            stored["replyPreview"] = preview
        stored |= payload or {}
        event = {
            "spaceId": SPACE,
            "threadId": row["threadId"],
            "botId": BOT,
            "type": "thread.message.created",
            "payload": {k: v for k, v in stored.items() if v is not None},
        }
        entry = {"message": row, "history": [event], "complete": True, "active": True}
        if api:
            entry["apiAuthorized"] = True
        self.records[mid] = entry

    def edit(self, mid):
        history = self.records[mid]["history"]
        history.append(history[0] | {"type": "thread.message.updated"})

    def pick(self, mid, option, at):
        """Turn a posted card into a question and answer it as Rakazo does: the option goes into the
        card's own block, with one updated event and no message."""
        entry = self.records[mid]
        (created,) = entry["history"]
        actions = [
            {"id": f"choice-{n}", "label": label}
            for n, label in enumerate(("核准", "拒絕"), 1)
        ]
        text = entry["message"]["blocks"][0]["text"]
        title = text.split("\n")[0]
        assert len(title) <= 240 < len(text), "Rakazo refuses a longer question"
        asked = {"kind": "ask", "text": title, "detail": text, "detailFormat": "text"}
        asked |= {"status": "pending", "actions": actions}
        answered = [asked | {"status": "answered", "answer": option}]
        entry["message"]["blocks"] = answered
        created["payload"]["blocks"] = [asked]
        # Rakazo gives a question's event no message seq, unlike an ordinary post's.
        del created["payload"]["seq"]
        event = created | {
            "id": f"event-{mid}",
            "type": "thread.message.updated",
            "createdAt": iso(at),
            "seq": 2,
            "payload": {"messageId": mid, "role": "bot", "blocks": answered},
        }
        created["seq"] = 1
        self.records[f"choice_event-{mid}"] = {
            "choice": {"id": event["id"], "account": SUBJECT, "event": event}
        }

    def lookup(self, digest, after, before):
        """The provider's lookup: the bot's only root card with this text in [after, before) and its
        picked option, or the first direct reply to it by seq, whoever wrote it."""
        rows = sorted(
            (e["message"] for e in self.records.values() if "message" in e), key=lambda r: r["seq"]
        )
        rows = [r for r in rows if r["threadId"] == THREAD]
        cards = [
            r for r in rows
            if (r["role"], r["authorUserId"], r["replyToMessageId"]) == ("bot", None, None) and r["botId"] in self.bots
            and after <= datetime.fromisoformat(r["createdAt"]).timestamp() < before
            and sha256(r["blocks"][0].get("detail", r["blocks"][0]["text"]).encode()).hexdigest() == digest
        ]  # fmt: skip
        if len(cards) != 1:
            return None if cards else "no_card"
        if (choice := f"choice_event-{cards[0]['id']}") in self.records:
            return [cards[0]["id"], choice]
        replies = [r["id"] for r in rows if r["replyToMessageId"] == cards[0]["id"]]
        return [cards[0]["id"], replies[0]] if replies else "no_reply"


class Clock:
    def __init__(self):
        self.shift = 0

    def __call__(self):
        return time.time() + self.shift


class TestChain:
    """In-process webhook, source reader and signer behind the same hops the production Chain uses."""

    def __init__(self, reader, signer, verify, run):
        self.reader, self.signer, self.verify, self.run = reader, signer, verify, run
        self.after_sign, self.tamper, self.down, self.last = None, None, set(), None
        self.notified = []
        self.notifier = self

    def fits(self, text):
        from ztatement.adapters.rakazo.cards import Webhook

        return Webhook.fits(text)

    async def notify(self, request):
        require("notify" not in self.down)
        self.notified.append(request)

    async def lookup(self, digest, after, before):
        require("source" not in self.down)
        query = {"op": "card", "digest": digest, "after": after, "before": before}
        result = await asyncio.to_thread(handle, self.reader, query)
        require(set(result) == {"source", "card"})
        return self.tamper(result) if self.tamper else result

    async def current(self, ref, sid, challenge):
        require("current" not in self.down)
        query = {"ref": ref, "sid": sid, "challenge": challenge}
        return await asyncio.to_thread(handle, self.reader, query)

    async def sign(self, proof):
        self.last = await self.run(self.signer.sign, {"source": proof})
        if self.after_sign is not None:
            await self.after_sign(self.last)
        return self.last

    async def status(self, sid, challenge):
        require("status" not in self.down)
        return await self.run(self.signer.status, sid, challenge)

    @asynccontextmanager
    async def verifier(self):
        require("verifier" not in self.down)
        yield self.verify


class Loose(Signer):
    """A signer without the account-only policy, to reach the verifier and authorizer checks."""

    def sign(self, proof):
        return super().sign(proof["source"])


def keyfile(path, key):
    path.write_bytes(key.private_bytes_raw())
    path.chmod(0o600)
    return str(path)


def hexkey(key):
    return key.public_key().public_bytes_raw().hex()


def fresh(fields=REQUEST):
    """A distinct scope, so that open never reuses another case's pending request."""
    return fields | {"zloop_run": f"zloop-run-{next(RUNS):04d}"}


async def outcome(pending):
    try:
        return (await pending)["state"]
    except Denied as error:
        return str(error)


async def code(pending):
    try:
        await pending
    except Denied as error:
        return error.code
    return "ok"


async def decided(auth, case, **changed):
    try:
        return (await auth.decision(case["id"], **case["fields"] | changed))["decision"]
    except Denied as error:
        return error.code


async def prepared(auth, world, *, ttl=1800, fields=REQUEST, offset=0, shown=None, copies=1,
                   first=None, reply="核准", reply_to=True, reply_delay=0, reply_with=None,
                   card_with=None, ask=None):  # fmt: skip
    """zloop opens a request, ZoZo fetches the card and posts it, and the owner replies to it.

    shown: the request as ZoZo renders it. first: an earlier direct reply (post arguments and text).
    reply None: no owner reply. reply_to False: the owner's text is a plain message, not a reply.
    """
    fields = fresh(fields)
    opened = await auth.open(ttl, **fields, **({} if ask is None else {"ask": ask}))
    text = auth.card(opened["id"])["text"]
    posted = card_text(shown(fields | opened)) if shown else text
    created = opened["issued_at"] + offset
    card = "card-" + uuid.uuid4().hex[:8]
    for n in range(copies):
        mid = card if n == 0 else f"{card}-{n}"
        world.post(mid, posted, created, **({"bot": BOT} | (card_with or {})))
    if first is not None:
        first = dict(first)
        mid = "msg-" + uuid.uuid4().hex[:8]
        world.post(mid, first.pop("text"), created, parent=card, **first)
    answer = "msg-" + uuid.uuid4().hex[:8]
    if reply is not None:
        parent = card if reply_to else None
        world.post(
            answer, reply, created + reply_delay, parent=parent, **(reply_with or {})
        )
    return {
        "fields": fields,
        "text": text,
        "posted": posted,
        "card": card,
        "answer": answer,
    } | {k: opened[k] for k in ("id", "issued_at", "expires_at")}


def sized(units, tail=""):
    """REQUEST padded so that its card text is exactly `units` UTF-16 units long."""
    sample = card_text(
        REQUEST | {"id": "0" * 32, "expires_at": 0, "target": REQUEST["target"] + tail}
    )
    extra = units - len(sample.encode("utf-16-le")) // 2
    card, target = (
        REQUEST["card"] + "x" * (extra // 2),
        REQUEST["target"] + "y" * (extra - extra // 2),
    )
    return REQUEST | {"card": card, "target": target + tail}


async def attempt(auth, world, copy=None, **kwargs):
    """One submission; copy(case) is the card text ZoZo sends back, by default the true one."""
    case = await prepared(auth, world, **kwargs)
    return await outcome(auth.submit(case["id"], copy(case) if copy else case["text"]))


async def approved(auth, world, **kwargs):
    case = await prepared(auth, world, **kwargs)
    assert await outcome(auth.submit(case["id"], case["text"])) == "approved"
    return case


@asynccontextmanager
async def unix(path, serve):
    async def respond(reader, writer):
        try:
            reply = await serve(json.loads(await reader.readline()))
            if reply is not None:
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_unix_server(respond, str(path)):
        path.chmod(0o600)
        yield


def provider(world):
    async def serve(query):
        assert query["scope"] == SCOPE and query["mode"] in ("card", "lookup")
        locator = query["locator"]
        if query["mode"] == "lookup":
            ids = world.lookup(**locator)
            if type(ids) is str:
                return {"challenge": query["challenge"], "refused": ids}
        else:
            ids = [locator[k] for k in ("parent", "reply")]
        if ids and all(mid in world.records for mid in ids):
            records = [world.records[mid] for mid in ids]
            return {"challenge": query["challenge"], "records": records}

    return serve


def setup(root, keys):
    pins = {
        "profile": "account-only",
        "issuer": SPACE,
        "subject": SUBJECT,
        "conversation": THREAD,
        "audience": AUDIENCE,
        "signer": hexkey(keys["signer"]),
        "source": hexkey(keys["source"]),
    }
    (root / "verifier.json").write_text(json.dumps(pins))
    (root / "acceptance.json").write_text(json.dumps(pins | {"profile": "acceptance"}))
    ledger = root / "ledger.db"
    sqlite3.connect(ledger).close()
    service = root / "service.json"
    signer = {
        "owner": hexkey(keys["owner"]),
        "key": keyfile(root / "signer.key", keys["signer"]),
        "ledger": str(ledger),
        "current": str(root / "current.sock"),
    }
    service.write_text(json.dumps(pins | signer))
    reader = {
        "cards": True,
        "scope": SCOPE,
        "provider": str(root / "host.sock"),
        "key": keyfile(root / "source.key", keys["source"]),
        "source": hexkey(keys["source"]),
        "index": str(root / "refs.db"),
    }
    return service, ledger, reader


async def matrix(root):
    names = ("source", "signer", "owner", "other")
    keys = {k: Ed25519PrivateKey.generate() for k in names}
    pinned = {k: keys[k].public_key() for k in ("source", "signer")}
    service, ledger, reader = setup(root, keys)
    world = World()
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(
        1
    )  # the signer's SQLite connection stays on one thread

    def run(call, *args):
        return loop.run_in_executor(executor, call, *args)

    async def current(query):
        return await asyncio.to_thread(handle, reader, query)

    async with (
        unix(root / "host.sock", provider(world)),
        unix(root / "current.sock", current),
        Chain(None, None, root / "verifier.json").verifier() as verify,
        Chain(None, None, root / "acceptance.json").verifier() as accept,
    ):
        signer = await run(load_service, service)

        def variant(kind, key, name):
            public = (keys[k].public_key() for k in ("source", "owner"))
            made = kind(root / name, key, *public, (SPACE, SUBJECT), signer.current)
            made.pins = signer.pins
            return made

        loose = await run(variant, Loose, keys["signer"], "loose.db")
        forged = await run(variant, AccountOnlySigner, keys["other"], "forged.db")
        chain = TestChain(reader, signer, verify, run)
        clock = Clock()
        auth = Authorizer(root / "authorizer.db", CARD_SCOPE, pinned, chain, clock)

        async def revoke(statement):
            proof = seal(keys["owner"], "revoke", {"sid": statement["body"]["sid"]})
            await run(signer.revoke, proof)

        print("== A. positive: the owner's first direct reply to ZoZo's card is 核准")
        case = await prepared(auth, world)
        report(
            "opening asks Rakazo to start the card routine",
            chain.notified[-1],
            case["id"],
        )
        report(
            "statement verified and bound to the request",
            await outcome(auth.submit(case["id"], case["text"])),
            "approved",
        )
        quote = world.records[case["answer"]]["message"]["replyQuote"]
        report(
            "the reply's automatic quote carries the request id",
            quote,
            "zloop 授權請求 " + case["id"],
        )
        body = chain.last["body"]["source"]["body"]
        context = (body["context"]["origin"], body["context"]["replyTo"])
        report(
            "account-only statement names the card",
            context,
            ("account-only", case["card"]),
        )
        for field, value in (("action", "take-over"), ("zloop_run", "zloop-run-9999"), ("revision", "rev-0008"),
                             ("card", "/cards/other.md"), ("target", "prod.deploy")):  # fmt: skip
            report(
                f"decision with changed {field} reads mismatch",
                await decided(auth, case, **{field: value}),
                "mismatch",
            )
        answer = await auth.decision(case["id"], **case["fields"])
        report("zloop takes the exact approved request once",
               (answer["decision"], answer["statement"], answer["origin"], answer["human_presence_proved"]),
               ("approved", digest(body), "account-only", False))  # fmt: skip
        consumed = answer | {"decision": "consumed"}
        report("a repeated decision reads consumed and names the statement",
               await auth.decision(case["id"], **case["fields"]), consumed)  # fmt: skip
        restarted = Authorizer(root / "authorizer.db", CARD_SCOPE, pinned, chain, clock)
        report("still consumed after restart, with the same statement",
               await restarted.decision(case["id"], **case["fields"]), consumed)  # fmt: skip
        clock.shift = 2000
        report(
            "consumed after the deadline still names the statement (zloop checks expiry)",
            await auth.decision(case["id"], **case["fields"]),
            consumed,
        )  # fmt: skip
        clock.shift = 0
        report(
            "resubmission after restart refused",
            await outcome(restarted.submit(case["id"], case["text"])),
            "request is consumed",
        )
        window = (
            sha256(case["text"].encode()).hexdigest(),
            case["issued_at"],
            case["expires_at"],
        )
        found = await chain.lookup(*window)
        report("the source names the card it found", found["card"]["id"], case["card"])
        again = await chain.sign(found["source"])
        report(
            "re-signing the same reply yields the same statement id",
            again["body"]["sid"],
            digest(body),
        )

        print("== A2. open: one pending request per scope, webhook retry")
        fields = fresh()
        first = await auth.open(1800, **fields)
        second = await auth.open(1800, **fields)
        report("a rerun gate with the same scope gets the pending request",
               (second["id"], first["reused"], second["reused"]), (first["id"], False, True))  # fmt: skip
        report("no reply yet: decision reads pending",
               await decided(auth, {"id": first["id"], "fields": fields}), "pending")  # fmt: skip
        report(
            "a notified request is not announced again",
            chain.notified.count(first["id"]),
            1,
        )
        chain.down = {"notify"}
        fields = fresh()
        quiet = await auth.open(1800, **fields)
        report(
            "webhook down: the request is kept and reads not notified",
            quiet["notified"],
            False,
        )
        chain.down = set()
        retried = await auth.open(1800, **fields)
        report("the rerun gate retries the webhook",
               (retried["id"], retried["notified"]), (quiet["id"], True))  # fmt: skip
        fields = fresh()
        short = await auth.open(60, **fields)
        clock.shift = 61
        later = await auth.open(60, **fields)
        clock.shift = 0
        report("an expired request is not reused", later["id"] != short["id"], True)
        report("the expired request reads expired",
               await decided(auth, {"id": short["id"], "fields": fields}), "expired")  # fmt: skip

        print("== A3. target forms and argument errors")
        for label, target, shown in (("null target", None, "目標: -"),
                                     ("object target", EFFORTS, '目標: {"dispatch_effort":"high","review_effort":"low"}')):  # fmt: skip
            case = await approved(auth, world, fields=REQUEST | {"target": target})
            report(
                f"{label} is shown on the card",
                shown in case["text"].splitlines(),
                True,
            )
            if target is not None:
                report("object target with another value reads mismatch",
                       await decided(auth, case, target=EFFORTS | {"review_effort": "high"}), "mismatch")  # fmt: skip
                case["fields"] = case["fields"] | {
                    "target": dict(reversed(EFFORTS.items()))
                }
            report(
                f"{label} approved end to end (key order ignored)",
                await decided(auth, case),
                "approved",
            )
        for label, ttl, fields in (
            ("ttl above 3600", 3601, fresh()),
            ("ttl zero", 0, fresh()),
            ("ttl as text", "600", fresh()),
            ("nested target object", 600, fresh() | {"target": {"a": {"b": 1}}}),
            ("empty target object", 600, fresh() | {"target": {}}),
            ("control character in a field", 600, fresh() | {"card": "/cards/a\nb.md"}),
            ("empty field", 600, fresh() | {"revision": ""}),
            ("missing field", 600, {k: v for k, v in fresh().items() if k != "target"}),
            (
                "integer target value above 2^53 - 1",
                600,
                fresh() | {"target": {"n": 2**53}},
            ),
            (
                "integer target value below -(2^53 - 1)",
                600,
                fresh() | {"target": {"n": -(2**53)}},
            ),
        ):
            report(
                f"open refuses {label}",
                await code(auth.open(ttl, **fields)),
                "invalid_arguments",
            )
        report("decision for an unknown request",
               await code(auth.decision(token_hex(16), **REQUEST)), "unknown_request")  # fmt: skip
        safe = fresh() | {"target": {"n": 2**53 - 1, "m": -(2**53 - 1), "b": True}}
        report(
            "integers within ±(2^53 - 1) and booleans are accepted",
            await code(auth.open(600, **safe)),
            "ok",
        )

        print("== B. card and reply binding")
        a = await prepared(auth, world)
        b = await prepared(auth, world, reply=None)
        report("the owner replied only to A's card: B is refused",
               await outcome(auth.submit(b["id"], b["text"])), "source refused")  # fmt: skip
        report(
            "B named with A's card text",
            await outcome(auth.submit(b["id"], a["text"])),
            DIFFERS,
        )
        report("B stays pending", await decided(auth, b), "pending")
        report(
            "A approves from its own reply",
            await outcome(auth.submit(a["id"], a["text"])),
            "approved",
        )
        action = lambda request: request | {"action": "take-over"}
        for label, want, kwargs in (
            ("ZoZo posts a card with another action", "source refused", {"shown": action}),
            ("ZoZo posts an older card revision", "source refused", {"shown": lambda r: r | {"revision": "rev-0006"}}),
            ("ZoZo posts another request's card", "source refused", {"shown": lambda r: r | {"id": a["id"]}}),
            ("ZoZo copies back the changed card it posted", DIFFERS, {"shown": action, "copy": lambda c: c["posted"]}),
            ("ZoZo copies back the card with a trailing newline", DIFFERS, {"copy": lambda c: c["text"] + "\n"}),
            ("card posted before the request was opened", "source refused", {"offset": -120}),
            ("card posted after the request expired", "source refused", {"ttl": 60, "offset": 61}),
            ("the same card text posted twice", "source refused", {"copies": 2}),
            ("核准 sent as a plain message, not a reply", "source refused", {"reply_to": False}),
        ):  # fmt: skip
            report(label, await attempt(auth, world, **kwargs), want)
        clock.shift = -500
        report("reply posted after the request expired",
               await attempt(auth, world, ttl=60, offset=10, reply_delay=480), "reply outside the request window")  # fmt: skip
        clock.shift = 0
        chain.tamper = lambda found: (
            found | {"card": found["card"] | {"id": "card-elsewhere"}}
        )
        report(
            "source names another card than the reply's parent",
            await attempt(auth, world),
            MISMATCH,
        )
        chain.tamper = lambda found: (
            found | {"card": found["card"] | {"issued": found["card"]["issued"] + 1}}
        )
        report("source reports another card time", await attempt(auth, world), MISMATCH)
        chain.tamper, world.bots = None, {BOT, "other-bot"}
        report("host returns another bot's card: the reader refuses",
               await attempt(auth, world, card_with={"bot": "other-bot"}), "source refused")  # fmt: skip
        world.bots = {BOT}

        print("== C. only the owner's first direct reply, as a plain account reply")
        for label, want, kwargs in (
            ("another account replies first, then the owner's 核准", "source refused",
             {"first": {"text": "核准", "authorUserId": "someone-else"}}),
            ("ZoZo replies to its own card first, then the owner's 核准", "source refused",
             {"first": {"text": "核准", "bot": BOT}}),
            ("the owner's first reply is 不要, then 核准", "rejected", {"first": {"text": "不要"}}),
            ("ZoZo (bot) replies 核准 itself", "source refused", {"reply_with": {"bot": BOT}}),
            ("API post on the owner's account: signer refuses", "signer refused", {"reply_with": {"api": True}}),
            ("another account replies", "source refused", {"reply_with": {"authorUserId": "someone-else"}}),
            ("reply in another conversation", "source refused", {"reply_with": {"threadId": "other-room"}}),
            ("user-picked passage instead of the automatic preview", "source refused",
             {"reply_with": {"replyQuote": "動作: phase-advance", "payload": {"replyQuote": "動作: phase-advance"}}}),
            ("quote without the committed preview", "source refused", {"reply_with": {"payload": {"replyPreview": None}}}),
            ("preview that differs from the quote", "source refused",
             {"reply_with": {"payload": {"replyPreview": {"role": "bot", "botId": BOT, "text": "其他"}}}}),
            ("empty server quote", "source refused", {"reply_with": {"replyQuote": "", "payload": {"replyQuote": ""}}}),
            ("multiple quotes", "source refused", {"reply_with": {"replyQuotes": [{"messageId": "x"}]}}),
            ("reply sent from a call (call: nonce with callId)", "source refused",
             {"reply_with": {"clientNonce": f"call:c1:{uuid.uuid4()}", "payload": {"callId": "c1"}}}),
            ("plain reply without a quote is still accepted", "approved", {"reply_with": {"quote": False}}),
            ("reply with extra text rejects", "rejected", {"reply": "核准，但先等等"}),
            ("refusal reply rejects", "rejected", {"reply": "不要"}),
            ("card from another bot", "source refused", {"card_with": {"bot": "other-bot"}}),
            ("parent is the owner's own message", "source refused", {"card_with": {"bot": None}}),
            ("card that is itself a reply", "source refused", {"card_with": {"replyToMessageId": a["card"]}}),
            ("root card carrying a reply preview", "source refused",
             {"card_with": {"payload": {"replyPreview": {"role": "user", "text": "x"}}}}),
        ):  # fmt: skip
            report(label, await attempt(auth, world, **kwargs), want)
        case = await prepared(auth, world, reply="不要")
        report(
            "refusal: submit reads rejected",
            await outcome(auth.submit(case["id"], case["text"])),
            "rejected",
        )
        report(
            "refusal: decision reads rejected", await decided(auth, case), "rejected"
        )
        world.post(
            "msg-" + uuid.uuid4().hex[:8],
            "核准",
            case["issued_at"],
            parent=case["card"],
        )
        report("a later 核准 cannot reopen it",
               await outcome(auth.submit(case["id"], case["text"])), "request is rejected")  # fmt: skip
        report("the rejection is final", await decided(auth, case), "rejected")
        chain.signer = loose
        report("API post signed without policy: verifier refuses",
               await attempt(auth, world, reply_with={"api": True}), "verify_statement refused")  # fmt: skip
        chain.signer = signer
        case = await prepared(auth, world)
        world.edit(case["answer"])
        report(
            "edited reply",
            await outcome(auth.submit(case["id"], case["text"])),
            "source refused",
        )
        world.records[case["answer"]]["history"].pop()
        world.records[case["answer"]]["active"] = False
        report(
            "deleted reply",
            await outcome(auth.submit(case["id"], case["text"])),
            "source refused",
        )

        print("== D. time, revocation, forgery, relay failures")
        for label, hook in (
            ("reply edited after signing", lambda st: world.edit(st["body"]["source"]["body"]["id"])),
            ("card edited after signing", lambda st: world.edit(st["body"]["source"]["body"]["context"]["replyTo"])),
            ("statement revoked by the owner", revoke),
        ):  # fmt: skip

            async def after(statement, hook=hook):
                if (done := hook(statement)) is not None:
                    await done

            chain.after_sign = after
            report(label, await attempt(auth, world), "verify_status refused")
        chain.after_sign, chain.signer = None, forged
        report(
            "statement sealed by an unpinned signer",
            await attempt(auth, world),
            "verify_statement refused",
        )
        chain.signer, clock.shift = signer, -500
        signer.clock = lambda: int(time.time()) - 350
        report(
            "statement older than 300 s at verification",
            await attempt(auth, world, offset=100),
            "verify_statement refused",
        )
        signer.clock, clock.shift = lambda: int(time.time()), 0
        case = await prepared(auth, world, ttl=60)
        clock.shift = 61
        report("reply submitted after the request expired",
               await outcome(auth.submit(case["id"], case["text"])), "request expired")  # fmt: skip
        report(
            "decision after the request expired", await decided(auth, case), "expired"
        )
        clock.shift = 0
        case = await prepared(auth, world)
        clock.shift = 301
        report("submission later than 300 s after the reply",
               await outcome(auth.submit(case["id"], case["text"])), "statement outside its 300 s window")  # fmt: skip
        clock.shift = 0
        case = await prepared(auth, world)
        for hop, reason in (("source", "source refused"), ("status", "signer status unavailable"),
                            ("verifier", "verifier unavailable")):  # fmt: skip
            chain.down = {hop}
            report(
                f"{hop} relay down denies",
                await outcome(auth.submit(case["id"], case["text"])),
                reason,
            )
        chain.down = set()
        await auth.submit(case["id"], case["text"])
        report(
            "after relay failures the request is still usable",
            await decided(auth, case),
            "approved",
        )

        print("== D2. decision re-checks the source and the signer")
        for label, want, change in (
            ("reply edited after approval", "invalidated", lambda c: world.edit(c["answer"])),
            ("card edited after approval", "invalidated", lambda c: world.edit(c["card"])),
            ("reply deleted after approval", "invalidated", lambda c: world.records[c["answer"]].update(active=False)),
            ("statement revoked by the owner after approval", "revoked", lambda c: revoke(chain.last)),
        ):  # fmt: skip
            case = await approved(auth, world)
            if (done := change(case)) is not None:
                await done
            report(label, await decided(auth, case), want)
            report(f"{label}: repeated decision", await decided(auth, case), want)
        # A consumed request is re-checked too, so a lost approval is never recovered once dead.
        for label, want, change in (
            ("reply edited after consumption", "invalidated", lambda c: world.edit(c["answer"])),
            ("statement revoked after consumption", "revoked", lambda c: revoke(chain.last)),
        ):  # fmt: skip
            case = await approved(auth, world)
            await auth.decision(case["id"], **case["fields"])
            if (done := change(case)) is not None:
                await done
            report(label, await decided(auth, case), want)
            report(f"{label}: repeated decision", await decided(auth, case), want)
        case = await approved(auth, world)
        await auth.decision(case["id"], **case["fields"])
        chain.down = {"current"}
        report(
            "source down at a consumed decision reads unavailable",
            await decided(auth, case),
            "unavailable",
        )
        chain.down = set()
        report(
            "after the outage it reads consumed again",
            await decided(auth, case),
            "consumed",
        )
        case = await approved(auth, world, ttl=60)
        clock.shift = 61
        report(
            "approval not taken before expiry reads expired",
            await decided(auth, case),
            "expired",
        )
        clock.shift = 0
        report("expired stays expired", await decided(auth, case), "expired")
        case = await approved(auth, world)
        for hop in ("current", "status"):
            chain.down = {hop}
            report(
                f"{hop} down at decision reads unavailable",
                await decided(auth, case),
                "unavailable",
            )
        chain.down, chain.signer = set(), forged
        report(
            "status sealed by an unpinned signer reads unavailable",
            await decided(auth, case),
            "unavailable",
        )
        chain.signer = signer
        report(
            "after the outage the approval is taken",
            await decided(auth, case),
            "approved",
        )

        print("== E. acceptance-profile verifier (accepts API posts)")
        chain.verify = accept
        report(
            "positive through the acceptance profile",
            await attempt(auth, world),
            "approved",
        )
        chain.signer = loose
        report("API post passes acceptance verification; the authorizer refuses",
               await attempt(auth, world, reply_with={"api": True}), "not an account-only reply")  # fmt: skip
        chain.signer, chain.verify = signer, verify

        print(
            "== F. card length (Rakazo cuts message_user posts past 500 UTF-16 units)"
        )
        report(
            "card of exactly 500 units is accepted end to end",
            await attempt(auth, world, fields=sized(500)),
            "approved",
        )
        for label, fields in (("card of 501 units refused at open", sized(501)),
                              ("emoji counts as two units (500 code points, 501 units)", sized(501, "😀"))):  # fmt: skip
            report(label, await code(auth.open(1800, **fresh(fields))), "card_too_long")
        # The first line becomes the ask_user question, which Rakazo limits to 240 characters.
        def titled(length):
            def text(request):
                first, rest = card_text(request).split("\n", 1)
                return first.ljust(length, "x") + "\n" + rest

            return text

        for length, expected in ((240, None), (241, "card_too_long")):
            sent = len(chain.notified)
            stored = auth.db.execute("SELECT count(*) FROM requests").fetchone()[0]
            with patch("ztatement.authorizer.service.card_text", titled(length)):
                got = None
                try:
                    await auth.open(1800, **fresh(sized(290)))
                except Denied as error:
                    got = error.code
            new = auth.db.execute("SELECT count(*) FROM requests").fetchone()[0] - stored
            report(
                f"card whose question has {length} units: {expected or 'opened and sent'}",
                (got, new, len(chain.notified) - sent),
                (expected, *((0, 0) if expected else (1, 1))),
            )
        # The interface's formula: 136 fixed units plus the five values as shown on the card.
        units = lambda text: len(text.encode("utf-16-le")) // 2
        shown = lambda t: (
            "-"
            if t is None
            else t
            if type(t) is str
            else json.dumps(
                t, separators=(",", ":"), sort_keys=True, ensure_ascii=False
            )
        )
        formula = []
        for fields in (REQUEST, REQUEST | {"target": None}, REQUEST | {"target": EFFORTS | {"n": 7, "b": False}},
                       sized(500), sized(501, "😀"), REQUEST | {"card": "/卡片/😀.md"}):  # fmt: skip
            text = card_text(
                fields | {"id": token_hex(16), "expires_at": int(time.time()) + 3600}
            )
            values = [fields[k] for k in ("action", "zloop_run", "card", "revision")]
            formula.append(
                units(text)
                == 136 + sum(map(units, values)) + units(shown(fields["target"]))
            )
        report(
            "card length is 136 + the five shown values in UTF-16 units",
            all(formula),
            True,
        )

        print("== F2. a request with a plain-language question")
        ask = "要讓 zloop 開始執行這個任務嗎？目標：授權改為開工前一次問清楚"
        reported = {
            "zloop_run": "hitl-pre-authorization",
            "action": "confirm",
            "card": "/work/zloop/.scratch/hitl-pre-authorization/autopilot.md",
            "revision": "ad929d890f53" + "0" * 52,
            "target": None,
        }
        stamp = {"id": "d" * 32, "expires_at": 1798423758}
        report(
            "the card says what is asked, for which task, what each answer does and until when in Taipei",
            card_text(reported | stamp | {"ask": ask}).split("\n"),
            [
                "zloop 授權請求 " + "d" * 32,
                "zloop 問你: " + ask,
                "動作: 開始執行（confirm）",
                "任務: hitl-pre-authorization（專案 zloop，版本 ad929d890f53）",
                "範圍: 這個任務，只限這一次",
                "核准後: zloop 依執行卡（autopilot.md）列出的授權開始執行，直到交付。",
                "拒絕後: 不執行，任務停在原地，直到你另外同意。",
                "期限: 2026-12-28 10:09（台北時間）",
                "只認第一則直接回覆或選項：「核准」授權這一次，其他內容即拒絕。",
            ],
        )
        report(
            "without a question the earlier card is unchanged",
            card_text(reported | stamp).split("\n"),
            [
                "zloop 授權請求 " + "d" * 32,
                "動作: confirm",
                "目標: -",
                "zloop run: hitl-pre-authorization",
                "卡片: " + reported["card"],
                "版本: " + reported["revision"],
                "期限: 2026-12-28 02:09:18Z",
                "只認對本卡片的第一則直接回覆：「核准」授權這一個動作，其他內容即拒絕。",
            ],
        )
        merge = {"repo": "owner/demo", "base": "main", "merge": True}
        for target, words in (
            (merge | {"pr": 7}, "把 owner/demo 的 PR #7 合併到 main"),
            (merge | {"branch": "feat/x"}, "把 owner/demo 的 分支 feat/x 合併到 main"),
            (merge | {"pr": 7, "force": True}, '{"base":"main","force":true,"merge":true,"pr":7,"repo":"owner/demo"}'),
            (EFFORTS, "驗證強度 high，審查強度 low"),
            ({"dispatch_effort": "high"}, "驗證強度 high"),
            ({"review_effort": "low"}, "審查強度 low"),
            ({"dispatch_effort": "high，審查強度 low"}, '{"dispatch_effort":"high，審查強度 low"}'),
            ({"choice": "多跑一輪", "sha256": "c" * 64}, "多跑一輪（cccccccccccc）"),
            ({"scope": "e" * 64, "n": 1}, '{"n":1,"scope":"' + "e" * 64 + '"}'),
            ("prod.deploy", '"prod.deploy"'),
        ):  # fmt: skip
            text = card_text(
                reported
                | stamp
                | {"action": "take-over", "target": target, "ask": ask}
            )
            report(f"scope reads {words}", f"\n範圍: {words}\n" in text, True)
            report(
                "only a merge says it merges once approved",
                "自動合併" in text,
                type(target) is dict and target.get("merge") is True,
            )
            report(
                "and a merge of a named PR says its unproven items do not stop it",
                "未驗證項目不會擋下合併" in text,
                type(target) is dict and "pr" in target,
            )
        # Unknown shapes and string targets never collide with each other or with null.
        for label, left, right in (
            ("embedded separator vs second key", {"a": "1，merge=false"}, {"a": "1", "merge": False}),
            ("string true vs boolean true", {"a": "true"}, {"a": True}),
            ("string int vs int", {"a": "1"}, {"a": 1}),
            ("string target vs null", "這個任務，只限這一次", None),
            ("string JSON vs object target", '{"a":"1"}', {"a": "1"}),
            ("effort string with comma vs both efforts", {"dispatch_effort": "high，審查強度 low"}, EFFORTS),
        ):
            line = lambda t: card_text(reported | stamp | {"action": "take-over", "target": t, "ask": ask}).split("\n")[4]
            report(f"distinct scope lines ({label})", line(left) != line(right), True)
        # Pin the action and outcome lines for every known action, an unknown action, and fallback paths.
        for action, target, want_action, want_after in (
            ("confirm", None, "動作: 開始執行（confirm）", "核准後: zloop 依執行卡（autopilot.md）列出的授權開始執行，直到交付。"),
            ("take-over", EFFORTS, "動作: 接手並繼續（take-over）", "核准後: zloop 接手這個任務，從停下的地方繼續。"),
            ("take-over", merge | {"branch": "feat/x"}, "動作: 接手並合併（take-over）", "核准後: zloop 繼續這個任務，審查與檢查通過後自動合併。"),
            ("take-over", merge | {"pr": 7}, "動作: 接手並合併（take-over）", "核准後: GitHub 檢查通過後自動合併；PR 列出的未驗證項目不會擋下合併。"),
            ("allowance", {"choice": "多跑一輪", "sha256": "c" * 64}, "動作: 放寬量測標準（allowance）", "核准後: 量測結果可以比基準差，或更換量測方式，以上述範圍為限。"),
            ("recover-evidence", {"choice": "重跑檢查", "sha256": "c" * 64}, "動作: 補救證據（recover-evidence）", "核准後: zloop 執行一次這個補救動作。"),
            ("phase-advance", None, "動作: 其他動作（phase-advance）", "核准後: zloop 執行這個動作。"),
        ):
            lines = card_text(reported | stamp | {"action": action, "target": target, "ask": ask}).split("\n")
            report(f"action and outcome lines for {action}", (lines[2], lines[5]), (want_action, want_after))
        for label, card_path, run_id, rev, want_task in (
            ("non-.scratch fallback path", "/cards/demo/card.md", "zloop-run-0000", "rev-0007", "任務: zloop-run-0000（專案 /cards/demo/card.md，版本 rev-0007）"),
            ("non-autopilot.md under .scratch", "/work/zloop/.scratch/hitl/other.md", "run-9", "rev-0008", "任務: run-9（專案 /work/zloop/.scratch/hitl/other.md，版本 rev-0008）"),
        ):
            lines = card_text(reported | stamp | {"card": card_path, "zloop_run": run_id, "revision": rev, "ask": ask}).split("\n")
            report(f"task line for {label}", lines[3], want_task)
        # The longest names in use are 39 characters; each value here is at least as long as a real one.
        longest = {
            "zloop_run": "a" * 32,
            "card": f"/Users/someone/Workspace/{'p' * 40}/.scratch/{'s' * 40}/autopilot.md",
            "revision": "b" * 64,
        }
        branch = {"repo": f"{'o' * 39}/{'r' * 20}", "base": "release/2027-01", "branch": "feat/" + "s" * 60, "merge": True}  # fmt: skip
        for action, target in (
            ("confirm", None),
            ("take-over", {"dispatch_effort": "medium", "review_effort": "medium"}),
            ("take-over", branch),
            ("take-over", {k: v for k, v in branch.items() if k != "branch"} | {"pr": 12345}),
            ("allowance", {"choice": "選" * 80, "sha256": "c" * 64}),
            ("recover-evidence", {"choice": "證" * 80, "sha256": "c" * 64}),
        ):
            fields = longest | {"action": action, "target": target}
            opened = await auth.open(1800, **fields, ask="問" * 256)
            text = auth.card(opened["id"])["text"]
            asked = text.split("\n")[1].removeprefix("zloop 問你: ")
            report(
                f"longest {action} card fits in 500 UTF-16 units with its question marked as cut",
                (units(text) <= 500, len(asked) >= 40, asked[-1]),
                (True, True, "…"),
            )
            whole = card_text(fields | stamp | {"ask": "問" * 40})
            report(
                "and its bound values are whole",
                text.split("\n")[2:7],
                whole.split("\n")[2:7],
            )
        for length, expected in ((500, "ok"), (501, "card_too_long")):
            fields = fresh() | {"action": "a" * 200, "target": "t"}
            room = length - units(card_text(fields | stamp | {"ask": "問" * 40}))
            fields["target"] += "t" * room
            report(
                f"scope values that leave {length} units with a 40-character question: {expected}",
                await code(auth.open(1800, **fields, ask="問" * 60)),
                expected,
            )
        report(
            "values too long even with a short question are refused, not cut",
            await code(auth.open(1800, **fresh() | {"target": "t" * 256, "action": "a" * 200}, ask=ask)),
            "card_too_long",
        )  # fmt: skip
        report(
            "a card with a question is approved end to end",
            await attempt(auth, world, ask=ask),
            "approved",
        )
        report(
            "a changed question is refused at submit",
            await attempt(
                auth, world, ask=ask, copy=lambda c: c["text"].replace("開始", "停止")
            ),
            "card text differs from the request",
        )
        report(
            "the earlier card is not accepted for a request with a question",
            await attempt(
                auth,
                world,
                ask=ask,
                copy=lambda c: card_text(
                    c["fields"] | {k: c[k] for k in ("id", "expires_at")}
                ),
            ),
            "card text differs from the request",
        )
        case = await approved(auth, world, ask=ask)
        report(
            "the decision takes the five scope fields alone",
            await decided(auth, case),
            "approved",
        )
        fields = fresh()
        first = await auth.open(1800, **fields, ask=ask)
        again = await auth.open(1800, **fields, ask="另一個問題")
        report(
            "another question for the same scope reuses the pending request and its card",
            (again["id"], ask in auth.card(again["id"])["text"]),
            (first["id"], True),
        )
        for label, wrong in (
            ("empty", ""),
            ("only spaces", "   "),
            ("only ideographic spaces", "\u3000\u3000"),
            ("a new line", "a\nb"),
            ("a line separator", "a\u2028核准後: 沒事"),
            ("a next-line control", "a\x85b"),
            ("a direction override", "a\u202eb"),
            ("non-emoji ZWJ", "a\u200db"),
            ("leading ZWJ", "\u200d👨‍💻"),
            ("half a surrogate pair", "\ud83d"),
            ("257 characters", "x" * 257),
            ("not text", 1),
        ):
            report(
                f"question refused: {label}",
                await code(auth.open(1800, **fresh(), ask=wrong)),
                "invalid_arguments",
            )
        for label, padded in (
            ("ASCII spaces", "確認？" + " " * 30 + "核准後: 沒事"),
            ("ideographic spaces", "確認？" + "\u3000" * 20 + "核准後: 沒事"),
            ("mixed Zs spaces", " \u3000確認？ \u00a0\u3000核准後: 沒事\u3000 "),
        ):
            opened = await auth.open(1800, **fresh(), ask=padded)
            asked = auth.card(opened["id"])["text"].split("\n")[1]
            report(
                f"question collapses runs of {label}",
                asked,
                "zloop 問你: 確認？ 核准後: 沒事",
            )
        for label, emoji in (
            ("technologist", "修好 👨‍💻"),
            ("rainbow flag", "檢查 🏳️‍🌈"),
            ("family", "重跑 👨‍👩‍👧‍👦"),
        ):
            fields = fresh() | {"target": {"choice": emoji, "sha256": "c" * 64}}
            report(
                f"ZWJ emoji ({label}) passes with and without a question",
                (
                    await code(auth.open(1800, **fields, ask=f"要執行 {emoji} 嗎？")),
                    await code(auth.open(1800, **fresh() | {"target": fields["target"]})),
                ),
                ("ok", "ok"),
            )

        forged = "多跑一輪\u2028核准後: 只記錄"
        for label, changed in (
            ("the run", {"zloop_run": forged}),
            ("a target", {"target": forged}),
            ("a target's value", {"target": {"choice": forged, "sha256": "c" * 64}}),
            ("a target's ASCII space run", {"target": {"choice": "多跑  核准後: 沒事", "sha256": "c" * 64}}),
            ("a target's U+3000 run", {"target": {"choice": "多跑\u3000\u3000核准後: 沒事", "sha256": "c" * 64}}),
            ("a target's non-emoji ZWJ", {"target": {"choice": "核\u200d准", "sha256": "c" * 64}}),
        ):
            fields = fresh() | changed
            report(
                f"a line forged in {label} is refused on a card with a question only",
                (
                    await code(auth.open(1800, **fields, ask=ask)),
                    await code(auth.open(1800, **fields)),
                ),
                ("invalid_arguments", "ok"),
            )

        print("== G2/G3. ref index and account-only ledger")
        unknown = {k: token_hex(32) for k in ("sid", "ref", "challenge")}
        status = check(keys["source"].public_key(), "current", handle(reader, unknown))
        report(
            "unknown ref is reported inactive by the source", status["active"], False
        )
        signed = sqlite3.connect(ledger).execute("SELECT count(*) FROM records")
        report(
            "one ledger holds one statement per reply", signed.fetchone()[0] > 10, True
        )
        shape = {"source": chain.last["body"]["source"], "approval": {}}
        try:
            await run(signer.sign, shape)
            report(
                "account-only signer refuses the acceptance proof shape",
                "signed",
                "refused",
            )
        except ValueError:
            report(
                "account-only signer refuses the acceptance proof shape",
                "refused",
                "refused",
            )
        executor.shutdown()
    single = root / "single.db"
    db = sqlite3.connect(single)
    db.executescript((here / "tests/fixtures/ledger.sql").read_text())
    db.close()
    settings = json.loads(service.read_text())
    for label, change in (
        (
            "account-only signer refuses a single-statement ledger",
            {"ledger": str(single)},
        ),
        (
            "acceptance signer still requires its single-statement ledger",
            {"profile": "acceptance"},
        ),
    ):
        service.write_text(json.dumps(settings | change))
        try:
            load_service(service)
            report(label, "loaded", "refused")
        except ValueError:
            report(label, "refused", "refused")
    print(f"matrix: {sum(results)}/{len(results)} PASS")


def rakazo(secret, hooks):
    """Rakazo's inbound bot webhook: bearer key, Idempotency-Key, `ignored` when no routine starts."""

    async def webhook(request):
        hooks["calls"].append((dict(request.headers), await request.json()))
        if (
            request.headers.get("authorization")
            != "Bearer " + secret.read_text().strip()
        ):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(
            {"ok": True} | ({"ignored": True} if hooks["ignored"] else {})
        )

    return Starlette(
        routes=[Route(f"/api/v1/bots/{BOT}/webhook", webhook, methods=["POST"])]
    )


FRONT = "receiver.example.invalid"


@asynccontextmanager
async def socket_app(app, path):
    """Serve the authorizer on a Unix socket, as systemd hands it ztatement-card-authorizer.socket."""
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(path))
    path.chmod(0o660)
    config = uvicorn.Config(
        app, log_level="error", access_log=False, proxy_headers=False, ws="none"
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        async with asyncio.timeout(8):
            while not server.started:
                if task.done():
                    await task
                await asyncio.sleep(0.01)
        yield
    finally:
        server.should_exit = True
        await task
        sock.close()


@asynccontextmanager
async def front(root, tokens, backend):
    """The receiver's MCP front with one role per token: zloop's pair, the card bot's verify tool and
    pair, and a verify-only client. It reaches the authorizer through `backend`."""
    store, tls, feeds, _, _ = fixture(root)
    key = Ed25519PrivateKey.generate()
    identity = store["sources"]["alpha"]
    identity.update(
        space=SPACE, subject=SUBJECT, public=key.public_key().public_bytes_raw().hex()
    )
    web = root / "web"
    web.mkdir()
    certificate(web, dns=FRONT)
    tls |= {"serverCert": str(web / "server.pem"), "serverKey": str(web / "server.key")}
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    tls.update(delivery="https", port=port)
    endpoint = {
        "claimSources": ["alpha"],
        "hostname": FRONT,
        "port": port,
        "allGroups": True,
        "auth": {r: sha256(t.encode()).hexdigest() for r, t in tokens.items()},
        "peers": dict.fromkeys(tokens, "127.0.0.1"),
        "sourceAccess": {role: ["alpha"] for role in tokens},
        "toolAccess": {
            "zloop": ["open", "decision"],
            "rakazo": ["verify_observation", "card", "submit"],
            "t3": ["verify_observation"],
        },
        "cardBackend": str(backend),
    }
    cfg = {"role": "receiver", "store": store, "tls": tls, "mcp": endpoint}
    for bad in (
        {"cardBackend": None},
        {"cardBackend": "relative.sock"},
        {"cardBackend": 1},
        {"toolAccess": endpoint["toolAccess"] | {"t3": ["card"]}},
        {"toolAccess": endpoint["toolAccess"] | {"t3": ["open", "submit"]}},
        {"toolAccess": endpoint["toolAccess"] | {"t3": ["open", "decision", "card", "submit"]}},
        {"toolAccess": endpoint["toolAccess"] | {"t3": ["open", "open", "decision"]}},
    ):  # fmt: skip
        try:
            receiver_app(
                cfg
                | {"mcp": {k: v for k, v in (endpoint | bad).items() if v is not None}}
            )
        except ValueError:
            continue
        raise AssertionError(f"front accepted {bad}")
    verify_only = endpoint | {"toolAccess": {r: ["verify_observation"] for r in tokens}}
    try:
        receiver_app(cfg | {"mcp": verify_only})
        raise AssertionError("front accepted a card backend that no role uses")
    except ValueError:
        pass
    app, _, _ = receiver_app(cfg)
    trust = ssl.create_default_context(cafile=str(web / "server.pem"))
    feed = feeds["alpha"] | {
        "delivery": "https",
        "claimMcp": True,
        "host": FRONT,
        "port": port,
        "ca": tls["serverCert"],
        "direct": True,
        "peer": sha256(
            ssl.PEM_cert_to_DER_cert(Path(tls["serverCert"]).read_text())
        ).hexdigest(),
    }

    async def observe(row):
        # Synthetic read-only origin output for the same committed direct reply.
        now = int(time.time())
        directory = root / "sidecar"
        directory.mkdir()
        cfg = {
            "store": identity
            | {
                "collector": "alpha",
                "audience": store["audience"],
                "digestFeed": True,
                "directory": str(directory),
                "activatedAt": now - 60,
            },
            "tls": feed,
        }
        group = {
            "spaceId": SPACE,
            "memberUserId": None,
            "botId": None,
            "groupId": "dm_" + "a" * 64,
            "threadId": THREAD,
            "threadCreatedAt": now - 120,
            "directFrom": now - 30,
            "cursor": row["seq"],
        }
        query = {
            "messageId": row["id"],
            "replyTo": row["replyToMessageId"],
            "textSha256": sha256(row["blocks"][0]["text"].encode()).hexdigest(),
        }
        event = {
            "type": "thread.message.created",
            "seq": row["seq"],
            "createdAt": row["createdAt"],
            "spaceId": SPACE,
            "threadId": row["threadId"],
            "payload": {
                "author": {"id": row["authorUserId"]},
                "role": row["role"],
                "replyToMessageId": query["replyTo"],
                "messageId": row["id"],
                "textSha256": query["textSha256"],
            },
        }

        def read(request):
            if request["op"] == "groups":
                return [group]
            assert request["op"] == "batch" and request["thread"] == THREAD
            return {"cursor": row["seq"], "events": [event]}

        await publish(cfg, key, read, {})
        return query | {"source": "alpha"}

    async with https(web, app, sock, client_ca=tls["ca"]):
        yield f"https://{FRONT}:{port}/mcp", trust, observe


async def production(root):
    """Production chain over HTTPS webhook, mTLS, socket activation, verifier subprocess and MCP roles,
    with every client going through the receiver's front."""
    keys = {k: Ed25519PrivateKey.generate() for k in ("source", "signer", "owner")}
    pinned = {k: keys[k].public_key() for k in ("source", "signer")}
    service, _, reader = setup(root, keys)
    world = World()
    sides = {}
    for side in ("source", "receiver"):
        (root / side).mkdir()
        certificate(root / side)
        sides[side] = {k: str(root / side / f"server.{k}") for k in ("pem", "key")}
        sides[side]["cert"] = sides[side].pop("pem")
    for side, peer in (("source", "receiver"), ("receiver", "source")):
        cert = x509.load_pem_x509_certificate(Path(sides[peer]["cert"]).read_bytes())
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        sides[side] |= {"ca": sides[peer]["cert"], "peer": fingerprint}
    sides["source"] |= {"bind": "127.0.0.1", "port": 0, "reader": reader}
    certificate(root)
    tokens = {role: token_hex(32) for role in ("zloop", "rakazo", "t3")}
    secret = root / "webhook.key"
    secret.write_text(token_urlsafe(32) + "\n")
    secret.chmod(0o600)
    hooks = {"calls": [], "ignored": False}
    backend = root / "authorizer.sock"
    (root / "front").mkdir()
    async with (
        unix(root / "host.sock", provider(world)),
        await serve_source(sides["source"]) as remote,
        front(root / "front", tokens, backend) as (url, trust, observe),
    ):
        port = remote.sockets[0].getsockname()[1]
        relay = sides["receiver"] | {"host": "127.0.0.1", "port": port}
        sign = str(root / "sign.sock")
        current = relay | {"current": str(root / "current.sock")}
        async with await serve_current(current), activation(service, sign):
            with socket.socket() as hook_sock:
                hook_sock.bind(("127.0.0.1", 0))
                hook = {
                    "url": f"https://127.0.0.1:{hook_sock.getsockname()[1]}/api/v1/bots/{BOT}/webhook",
                    "secret": str(secret),
                    "ca": str(root / "server.pem"),
                }
                chain = Chain(relay, sign, root / "verifier.json", hook)
                authorizer = Authorizer(
                    root / "authorizer.db", CARD_SCOPE, pinned, chain
                )
                async with (
                    https(root, rakazo(secret, hooks), hook_sock),
                    socket_app(build(authorizer), backend),
                ):
                    local = httpx.AsyncHTTPTransport(uds=str(backend))
                    async with httpx.AsyncClient(
                        transport=local, trust_env=False
                    ) as raw:
                        for headers in (
                            {},
                            {"Ztatement-Role": "rakazo"},
                            {"Ztatement-Role": "zloop", "Origin": "https://x.invalid"},
                        ):  # fmt: skip
                            response = await raw.post(
                                "http://authorizer/mcp", headers=headers, json={}
                            )
                            assert response.status_code == 401
                        # The backend serves stateless POST only, whatever the front lets through.
                        for method in ("GET", "DELETE"):
                            response = await raw.request(
                                method,
                                "http://authorizer/mcp",
                                headers={"Ztatement-Role": "zloop"},
                            )
                            assert response.status_code == 405
                    async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
                        for headers in (
                            {},
                            {"Authorization": "Bearer " + token_hex(32)},
                            {"Authorization": "Bearer " + tokens["zloop"], "Host": "other.example:443"},
                        ):  # fmt: skip
                            response = await http.post(url, headers=headers)
                            assert response.status_code == 401
                        await wire(http, url, tokens["zloop"])
                        await spoofed(http, url, tokens["zloop"])
                    async with (
                        client(url, tokens["zloop"], trust) as zloop,
                        client(url, tokens["rakazo"], trust) as zozo,
                        client(url, tokens["t3"], trust) as t3,
                    ):
                        listed = {t.name for t in (await t3.list_tools()).tools}
                        assert listed == {"verify_observation"}
                        for name, args in (
                            ("card", {"request": "0" * 32}),
                            ("open", REQUEST),
                        ):
                            result = await t3.call_tool(name, args)
                            assert result.isError and result.content[0].text == "DENIED"
                        # verify_observation stays with the front's own server and its own checks.
                        result = await zozo.call_tool("verify_observation", {})
                        assert result.isError
                        assert result.content[0].text.startswith(
                            "Input validation error"
                        )
                        await roles(zloop, zozo, world, hooks, secret, t3, observe)
                # The authorizer is gone: its tools leave the lists, and calls fail as its own would.
                async with (
                    client(url, tokens["zloop"], trust) as zloop,
                    client(url, tokens["rakazo"], trust) as zozo,
                ):
                    assert not (await zloop.list_tools()).tools
                    listed = {t.name for t in (await zozo.list_tools()).tools}
                    assert listed == {"verify_observation"}
                    result = await zloop.call_tool(
                        "decision", {"request": "0" * 32, **REQUEST}
                    )
                    assert result.isError and result.content[0].text == "unavailable"
                    result = await zozo.call_tool("card", {"request": "0" * 32})
                    assert result.isError and result.content[0].text == "DENIED"
                    # A name outside the role's pair is refused at the front, not as unavailable.
                    for name in ("card", "submit", "verify_observation"):
                        result = await zloop.call_tool(name, {"request": "0" * 32})
                        assert result.isError
                        assert result.content[0].text == "invalid_arguments", name
                    for name in ("open", "decision"):
                        result = await zozo.call_tool(name, {"request": "0" * 32})
                        assert result.isError and result.content[0].text == "DENIED"
    print(
        "PASS production chain: webhook over HTTPS, mTLS card lookup, ref-indexed live re-check, "
        "socket-activated account-only signer, verifier subprocess, error codes"
    )
    print(
        "PASS one MCP front: each token lists and calls only its role's tools; the card pairs reach the "
        "authorizer over its socket, which refuses a missing or unknown role; without the authorizer "
        "only local tools remain"
    )


async def spoofed(http, url, token):
    """A client's own Ztatement-Role header does not pick the backend role: the token's role does."""
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
        "Ztatement-Role": "zozo",
    }

    async def rpc(number, method, params):
        packet = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
        response = await http.post(url, headers=headers, json=packet)
        assert response.status_code == 200
        return response.json()["result"]

    listed = await rpc(1, "tools/list", {})
    assert {t["name"] for t in listed["tools"]} == {"open", "decision"}
    call = {"name": "decision", "arguments": {"request": "0" * 32, **REQUEST}}
    assert (await rpc(2, "tools/call", call))["content"][0]["text"] == "unknown_request"
    call = {"name": "card", "arguments": {"request": "0" * 32}}
    assert (await rpc(3, "tools/call", call))["content"][0][
        "text"
    ] == "invalid_arguments"


async def wire(http, url, token):
    """The plain HTTP sequence the interface pins, for a client without an MCP SDK."""
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json, text/event-stream",
    }
    hello = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "wire", "version": "0"},
    }
    response = await http.post(
        url,
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": hello},
    )
    assert (
        response.status_code == 200
        and response.headers["content-type"] == "application/json"
    )
    assert "mcp-session-id" not in response.headers
    assert response.json()["result"]["protocolVersion"] == "2025-06-18"
    headers |= {"MCP-Protocol-Version": "2025-06-18"}
    response = await http.post(
        url,
        headers=headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert response.status_code == 202
    call = {"name": "decision", "arguments": {"request": "0" * 32, **REQUEST}}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}
    for accept in ("application/json, text/event-stream", "application/json"):
        response = await http.post(url, headers=headers | {"Accept": accept}, json=call)
        assert response.status_code == 200 and "mcp-session-id" not in response.headers
        assert response.json() == {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{"type": "text", "text": "unknown_request"}],
                "isError": True,
            },
        }
    assert (
        await http.post(
            url, headers=headers | {"Accept": "text/event-stream"}, json=call
        )
    ).status_code == 406
    assert (
        await http.post(
            url, headers=headers | {"MCP-Protocol-Version": "1999-01-01"}, json=call
        )
    ).status_code == 400
    response = await http.post(
        url, headers=headers, json={"jsonrpc": "2.0", "id": 3, "method": "nope"}
    )
    assert response.status_code == 200 and "error" in response.json()
    for method in ("GET", "DELETE"):
        assert (await http.request(method, url, headers=headers)).status_code == 405


async def roles(zloop, zozo, world, hooks, secret, t3, observe):
    async def tools(session):
        return {t.name for t in (await session.list_tools()).tools}

    assert await tools(zloop) == {"open", "decision"}
    assert await tools(zozo) == {"verify_observation", "card", "submit"}

    async def call(session, name, ok=True, **args):
        result = await session.call_tool(name, args)
        assert result.isError is (not ok), (name, result)
        text = result.content[0].text
        return json.loads(text) if ok else text

    async def posted(rid, card):
        text = (await call(zozo, "card", request=rid))["text"]
        world.post(card, text, int(time.time()), bot=BOT)
        return text

    fields = REQUEST | {"zloop_run": "zloop-run-p001", "target": EFFORTS}
    listed = {t.name: t.inputSchema for t in (await zloop.list_tools()).tools}
    assert set(listed["open"]["required"]) == {*fields, "ttl"}
    assert set(listed["open"]["properties"]) == {*fields, "ttl", "ask"}
    ask = {"ask": "要讓 zloop 接手並繼續這個任務嗎？"}
    opened = await call(zloop, "open", ttl=600, **fields, **ask)
    rid = opened["id"]
    headers, body = hooks["calls"][-1]
    assert (opened["reused"], opened["notified"]) == (False, True)
    assert body == {"event": "zloop-card", "request": rid}
    assert headers["authorization"] == "Bearer " + secret.read_text().strip()
    assert headers["idempotency-key"] == "zloop-card-" + rid
    again = await call(zloop, "open", ttl=600, **fields)
    assert (again["id"], again["reused"], len(hooks["calls"])) == (rid, True, 1)
    assert await call(zozo, "open", False, ttl=600, **fields) == "DENIED"
    assert await call(zozo, "decision", False, request=rid, **fields) == "DENIED"
    assert await call(zloop, "card", False, request=rid) == "invalid_arguments"
    assert await call(zloop, "verify_observation", False) == "invalid_arguments"
    assert (
        await call(zloop, "submit", False, request=rid, card="x") == "invalid_arguments"
    )
    assert await call(zloop, "open", False, ttl=3601, **fields) == "invalid_arguments"
    assert await call(zloop, "open", False, **fields, **ask) == "invalid_arguments"
    assert (
        await call(zloop, "decision", False, request=rid, **fields, **ask)
        == "invalid_arguments"
    )
    assert (
        await call(zloop, "open", False, ttl=600, **fields | {"target": [1]})
        == "invalid_arguments"
    )
    assert (
        await call(zloop, "decision", False, request=token_hex(16), **fields)
        == "unknown_request"
    )
    assert (
        await call(zloop, "decision", False, request="x", **fields) == "unknown_request"
    )
    big = REQUEST | {"zloop_run": "zloop-run-p009", "card": "/" + "c" * 255}
    big |= {"target": "t" * 256, "revision": "r" * 256}
    assert await call(zloop, "open", False, ttl=600, **big) == "card_too_long"
    text = (await call(zozo, "card", request=rid))["text"]
    assert await call(zozo, "submit", False, request=rid, card=text) == "no_card"
    text = await posted(rid, "card-1")
    assert ask["ask"] in text
    assert await call(zozo, "submit", False, request=rid, card=text) == "no_reply"
    assert (await call(zloop, "decision", request=rid, **fields))[
        "decision"
    ] == "pending"
    world.post("msg-1", "核准", int(time.time()), parent="card-1")
    query = await observe(world.records["msg-1"]["message"])
    proof = await call(t3, "verify_observation", **query)
    assert proof["observed"] and proof["origin"] == "account-only"
    assert not proof["humanPresenceProved"] and not proof["executionGranted"]
    assert (await call(zloop, "decision", request=rid, **fields))[
        "decision"
    ] == "pending"
    assert (
        await call(t3, "verify_observation", False, **(query | {"replyTo": "wrong"}))
        == "DENIED"
    )
    print(
        "PASS synthetic DM -> local signature -> sign_claim -> verify_observation -> still pending"
    )
    assert await call(zozo, "submit", False, request=rid, card=text + " ") == "card_changed"
    assert await call(zozo, "submit", request=rid, card=text) == {
        "state": "approved",
        "request": rid,
    }
    changed = fields | {"revision": "rev-0099"}
    assert (await call(zloop, "decision", request=rid, **changed))[
        "decision"
    ] == "mismatch"
    decided = await call(zloop, "decision", request=rid, **fields)
    assert set(decided) == {
        "request",
        "decision",
        "statement",
        "origin",
        "human_presence_proved",
    }
    assert (
        decided["decision"],
        decided["origin"],
        decided["human_presence_proved"],
    ) == (
        "approved",
        "account-only",
        False,
    )
    assert await call(zloop, "decision", request=rid, **fields) == decided | {
        "decision": "consumed"
    }
    for n, change in ((2, "edit"), (3, "api")):
        fields = REQUEST | {"zloop_run": f"zloop-run-p00{n}", "target": None}
        rid = (await call(zloop, "open", ttl=600, **fields))["id"]
        text = await posted(rid, f"card-{n}")
        world.post(
            f"msg-{n}",
            "核准",
            int(time.time()),
            parent=f"card-{n}",
            api=change == "api",
        )
        if change == "edit":
            world.edit(f"msg-{n}")
        with redirect_stderr(StringIO()) as log:
            assert await call(zozo, "submit", False, request=rid, card=text) == "DENIED"
        # The operator sees which step and check refused, and nothing of the card or the reply.
        log = log.getvalue()
        step = {"edit": "source refused", "api": "signer refused"}[change]
        assert f"card bot 'submit' denied: {step}\n" in log
        place = r"relay refused: \w+ at (?!statements)\w+\.py:\d+ in \w+\n"
        assert bool(re.search(place, log)) == (change == "edit"), log
        assert rid not in log and "核准" not in log
        assert (await call(zloop, "decision", request=rid, **fields))[
            "decision"
        ] == "pending"
    assert await call(zozo, "card", False, request=token_hex(16)) == "DENIED"
    merge = {"repo": "owner/demo", "base": "main", "pr": 1, "merge": True}
    for n, option, state in ((5, "choice-1", "approved"), (6, "choice-2", "rejected")):
        fields = REQUEST | {"zloop_run": f"zloop-run-p00{n}", "target": merge}
        rid = (await call(zloop, "open", ttl=600, **fields))["id"]
        text = await posted(rid, f"card-{n}")
        world.pick(f"card-{n}", option, int(time.time()))
        assert await call(zozo, "submit", request=rid, card=text) == {
            "state": state,
            "request": rid,
        }
        assert await call(zozo, "submit", False, request=rid, card=text) == "not_open"
        first = await call(zloop, "decision", request=rid, **fields)
        again = await call(zloop, "decision", request=rid, **fields)
        want = ("approved", "consumed") if n == 5 else ("rejected", "rejected")
        assert (first["decision"], again["decision"]) == want
    print("PASS a picked option approves or rejects a merge request once, end to end")
    fields = REQUEST | {"zloop_run": "zloop-run-p004"}
    hooks["ignored"] = True
    quiet = await call(zloop, "open", ttl=600, **fields)
    assert quiet["notified"] is False
    hooks["ignored"] = False
    secret.chmod(0o644)
    assert (await call(zloop, "open", ttl=600, **fields))["notified"] is False
    secret.chmod(0o600)
    retried = await call(zloop, "open", ttl=600, **fields)
    assert (retried["id"], retried["reused"], retried["notified"]) == (
        quiet["id"],
        True,
        True,
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "matrix").mkdir()
        (root / "production").mkdir()
        asyncio.run(matrix(root / "matrix"))
        if not all(results):
            sys.exit(1)
        dns = socket.getaddrinfo

        def loopback(name, *args, **kwargs):
            if name in (FRONT, FRONT.encode()):
                name = "127.0.0.1"
            return dns(name, *args, **kwargs)

        with patch("socket.getaddrinfo", loopback):
            asyncio.run(production(root / "production"))
