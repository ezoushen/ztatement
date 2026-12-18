"""Card authorization matrix with synthetic Rakazo rows and disposable keys.

Rakazo card reply -> card-mode source reader with ref index -> account-only signer -> pinned verifier
(project_verify.py subprocess) -> authorizer. The last phase runs the production chain: mTLS source
relay, socket-activated signer process, verifier subprocess and the HTTPS MCP edge with two roles.
"""

import asyncio
import json
import socket
import sqlite3
import ssl
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from tests.e2e.central_test import activation
from tests.support.https import certificate, client, https
from ztatement.approval.ct_signer import AccountOnlySigner, load_service
from ztatement.authorizer.server import Chain, build
from ztatement.authorizer.service import Authorizer, Denied, card_text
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
    "zloop_run": "zloop-run-42",
    "action": "phase-advance",
    "card": "/cards/demo/card.md",
    "revision": "sha256:rev-7",
    "target": "demo.preview",
}
MISMATCH = "reply is not to this request's card"
PHRASE = "reply is not the approval phrase"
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


class Clock:
    def __init__(self):
        self.shift = 0

    def __call__(self):
        return time.time() + self.shift


class TestChain:
    """In-process source reader and signer behind the same hops the production Chain uses."""

    def __init__(self, reader, signer, verify, run):
        self.reader, self.signer, self.verify, self.run = reader, signer, verify, run
        self.after_sign, self.down, self.last = None, set(), None

    async def proofs(self, card, reply):
        require("source" not in self.down)
        query = {"op": "proofs", "parent": card, "reply": reply}
        result = await asyncio.to_thread(handle, self.reader, query)
        require(set(result) == {"source"})
        return result["source"]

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


async def outcome(pending):
    try:
        await pending
    except Denied as error:
        return str(error)
    return "approved"


def ruling(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)["state"]
    except Denied as error:
        return str(error)


def prepared(auth, world, *, ttl=1800, fields=REQUEST, offset=0, shown=None, posted=None,
             reply="核准", reply_with=None, card_with=None):  # fmt: skip
    """ZoZo fetches and posts the card, reports it, and the owner replies."""
    request = auth.open(ttl, **fields)
    created = request["issued_at"] + offset
    text = card_text(shown(request)) if shown else auth.card(request["id"])["text"]
    card, answer = "card-" + uuid.uuid4().hex[:8], "msg-" + uuid.uuid4().hex[:8]
    world.post(card, text, created, **({"bot": BOT} | (card_with or {})))
    auth.posted(request["id"], *(posted or (lambda c, at: (c, iso(at))))(card, created))
    world.post(answer, reply, created, parent=card, **(reply_with or {}))
    return request, card, answer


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


async def attempt(auth, world, **kwargs):
    request, _, answer = prepared(auth, world, **kwargs)
    return await outcome(auth.submit(request["id"], answer))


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
        assert query["scope"] == SCOPE and query["mode"] == "card"
        ids = [query["locator"][k] for k in ("parent", "reply")]
        if all(mid in world.records for mid in ids):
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
        auth = Authorizer(root / "authorizer.db", CARD_SCOPE, chain, clock)

        print("== A. positive: the owner replies 核准 to ZoZo's card")
        request, card, answer = prepared(auth, world)
        report(
            "statement verified and bound to the request",
            await outcome(auth.submit(request["id"], answer)),
            "approved",
        )
        body = chain.last["body"]["source"]["body"]
        context = (body["context"]["origin"], body["context"]["replyTo"])
        report("account-only statement names the card", context, ("account-only", card))
        for field, value in (("action", "merge"), ("zloop_run", "zloop-run-43"), ("revision", "sha256:rev-8"),
                             ("card", "/cards/other.md"), ("target", "prod.deploy")):  # fmt: skip
            changed = REQUEST | {field: value}
            report(f"decision with changed {field} refused",
                   ruling(auth.decision, request["id"], **changed),
                   "action, run, card, revision or target changed")  # fmt: skip
        decided = auth.decision(request["id"], **REQUEST)
        report("zloop consumes the exact approved request once",
               (decided["state"], decided["statement"], decided["humanPresenceProved"]),
               ("approved", digest(body), False))  # fmt: skip
        report(
            "second consumption refused",
            ruling(auth.decision, request["id"], **REQUEST),
            "request is consumed",
        )
        restarted = Authorizer(root / "authorizer.db", CARD_SCOPE, chain, clock)
        report(
            "consumption after restart refused",
            ruling(restarted.decision, request["id"], **REQUEST),
            "request is consumed",
        )
        report(
            "resubmission after restart refused",
            await outcome(restarted.submit(request["id"], answer)),
            "request is consumed",
        )
        waiting = auth.open(1800, **REQUEST)
        report(
            "no reply yet: decision stays pending",
            ruling(auth.decision, waiting["id"], **REQUEST),
            "pending",
        )
        again = await chain.sign(await chain.proofs(card, answer))
        report(
            "re-signing the same reply yields the same statement id",
            again["body"]["sid"],
            digest(body),
        )

        print("== B. wrong binding")
        other = auth.open(1800, **REQUEST | {"action": "merge"})
        _, card_a, answer_a = prepared(auth, world)
        merge = REQUEST | {"action": "merge"}
        second = prepared(auth, world, fields=merge)[0]["id"]
        misdirected = await outcome(auth.submit(second, answer_a))
        report(
            "reply to request A's card submitted for B", misdirected, "source refused"
        )
        report(
            "B stays pending after it",
            ruling(auth.decision, second, **merge),
            "pending",
        )
        for label, want, kwargs in (
            ("ZoZo shows a different action", MISMATCH, {"shown": lambda r: r | {"action": "demo.preview"}}),
            ("ZoZo shows an older card revision", MISMATCH, {"shown": lambda r: r | {"revision": "sha256:rev-6"}}),
            ("ZoZo shows another request's card", MISMATCH, {"shown": lambda r: r | {"id": other["id"]}}),
            ("ZoZo reports a card the reply does not answer", "source refused", {"posted": lambda c, at: (card_a, iso(at))}),
            ("ZoZo reports a wrong card time", MISMATCH, {"posted": lambda c, at: (c, iso(at + 5))}),
            ("card posted before the request was opened", "reply outside the request window", {"offset": -120}),
        ):  # fmt: skip
            report(label, await attempt(auth, world, **kwargs), want)

        print("== C. not a plain account reply from the owner")
        for label, want, kwargs in (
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
            ("reply with extra text", PHRASE, {"reply": "核准，但先等等"}),
            ("refusal reply", PHRASE, {"reply": "不要"}),
            ("card from another bot", "source refused", {"card_with": {"bot": "other-bot"}}),
            ("parent is the owner's own message", "source refused", {"card_with": {"bot": None}}),
            ("card that is itself a reply", "source refused", {"card_with": {"replyToMessageId": card_a}}),
            ("root card carrying a reply preview", "source refused",
             {"card_with": {"payload": {"replyPreview": {"role": "user", "text": "x"}}}}),
        ):  # fmt: skip
            report(label, await attempt(auth, world, **kwargs), want)
        chain.signer = loose
        report("API post signed without policy: verifier refuses",
               await attempt(auth, world, reply_with={"api": True}), "verify_statement refused")  # fmt: skip
        chain.signer = signer
        request, _, answer = prepared(auth, world)
        world.edit(answer)
        report(
            "edited reply",
            await outcome(auth.submit(request["id"], answer)),
            "source refused",
        )
        world.records[answer]["history"].pop()
        world.records[answer]["active"] = False
        report(
            "deleted reply",
            await outcome(auth.submit(request["id"], answer)),
            "source refused",
        )

        print("== D. time, revocation, forgery, relay failures")

        async def revoke(statement):
            proof = seal(keys["owner"], "revoke", {"sid": statement["body"]["sid"]})
            await run(signer.revoke, proof)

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
        request, _, answer = prepared(auth, world, ttl=60)
        clock.shift = 61
        report(
            "reply submitted after the request expired",
            await outcome(auth.submit(request["id"], answer)),
            "request expired",
        )
        report(
            "decision after the request expired",
            ruling(auth.decision, request["id"], **REQUEST),
            "request expired",
        )
        clock.shift = 0
        request, _, answer = prepared(auth, world)
        clock.shift = 301
        report("submission later than 300 s after the reply",
               await outcome(auth.submit(request["id"], answer)), "statement outside its 300 s window")  # fmt: skip
        clock.shift = 0
        request, _, answer = prepared(auth, world)
        for hop, reason in (("source", "source refused"), ("status", "signer status unavailable"),
                            ("verifier", "verifier unavailable")):  # fmt: skip
            chain.down = {hop}
            report(
                f"{hop} relay down denies",
                await outcome(auth.submit(request["id"], answer)),
                reason,
            )
        chain.down = set()
        await auth.submit(request["id"], answer)
        report(
            "after relay failures the request is still usable",
            ruling(auth.decision, request["id"], **REQUEST),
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
            try:
                auth.open(1800, **fields)
                report(label, "opened", "card text too long")
            except Denied as error:
                report(label, str(error), "card text too long")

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


async def production(root):
    """Production chain over mTLS, socket activation, verifier subprocess and HTTPS MCP roles."""
    keys = {k: Ed25519PrivateKey.generate() for k in ("source", "signer", "owner")}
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
    trust = ssl.create_default_context(cafile=str(root / "server.pem"))
    tokens = {role: token_hex(32) for role in ("zloop", "zozo")}
    auth = {role: sha256(value.encode()).hexdigest() for role, value in tokens.items()}
    async with (
        unix(root / "host.sock", provider(world)),
        await serve_source(sides["source"]) as remote,
    ):
        port = remote.sockets[0].getsockname()[1]
        relay = sides["receiver"] | {"host": "127.0.0.1", "port": port}
        sign = str(root / "sign.sock")
        current = relay | {"current": str(root / "current.sock")}
        async with await serve_current(current), activation(service, sign):
            chain = Chain(relay, sign, root / "verifier.json")
            authorizer = Authorizer(root / "authorizer.db", CARD_SCOPE, chain)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                host = "127.0.0.1:" + str(sock.getsockname()[1])
                url = "https://" + host + "/mcp"
                async with https(root, build(authorizer, host, auth), sock):
                    async with httpx.AsyncClient(verify=trust, trust_env=False) as http:
                        for headers in (
                            {},
                            {"Authorization": "Bearer " + token_hex(32)},
                            {"Authorization": "Bearer " + tokens["zloop"], "Host": "other.example:443"},
                        ):  # fmt: skip
                            response = await http.post(url, headers=headers)
                            assert response.status_code == 401
                    async with (
                        client(url, tokens["zloop"], trust) as zloop,
                        client(url, tokens["zozo"], trust) as zozo,
                    ):
                        await roles(zloop, zozo, world)
    print(
        "PASS production chain: mTLS card proofs, ref-indexed live status, socket-activated "
        "account-only signer, verifier subprocess, HTTPS roles, edit and API denial"
    )


async def roles(zloop, zozo, world):
    async def tools(session):
        return {t.name for t in (await session.list_tools()).tools}

    assert await tools(zloop) == {"open", "decision"}
    assert await tools(zozo) == {"card", "posted", "submit"}

    async def call(session, name, ok=True, **args):
        result = await session.call_tool(name, args)
        assert result.isError is (not ok), (name, result)
        return json.loads(result.content[0].text) if ok else None

    async def posted(rid, card, at):
        text = (await call(zozo, "card", request=rid))["text"]
        world.post(card, text, at, bot=BOT)
        await call(zozo, "posted", request=rid, message=card, created=iso(at))

    rid = (await call(zloop, "open", ttl=600, **REQUEST))["id"]
    await call(zozo, "open", False, ttl=600, **REQUEST)
    await call(zozo, "decision", False, request=rid, **REQUEST)
    await call(zloop, "card", False, request=rid)
    now = int(time.time())
    await call(zloop, "posted", False, request=rid, message="card-1", created=iso(now))
    await posted(rid, "card-1", now)
    await call(zloop, "submit", False, request=rid, reply="msg-1")
    assert (await call(zloop, "decision", request=rid, **REQUEST))["state"] == "pending"
    world.post("msg-1", "核准", now, parent="card-1")
    assert (await call(zozo, "submit", request=rid, reply="msg-1"))[
        "state"
    ] == "approved"
    await call(zloop, "decision", False, request=rid, **REQUEST | {"revision": "x"})
    decided = await call(zloop, "decision", request=rid, **REQUEST)
    assert (decided["state"], decided["origin"]) == ("approved", "account-only")
    await call(zloop, "decision", False, request=rid, **REQUEST)
    rid = (await call(zloop, "open", ttl=600, **REQUEST))["id"]
    await posted(rid, "card-2", now)
    world.post("msg-2", "核准", now, parent="card-2")
    world.edit("msg-2")
    await call(zozo, "submit", False, request=rid, reply="msg-2")
    world.post("msg-3", "核准", now, parent="card-2", api=True)
    await call(zozo, "submit", False, request=rid, reply="msg-3")
    assert (await call(zloop, "decision", request=rid, **REQUEST))["state"] == "pending"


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
        asyncio.run(production(root / "production"))
