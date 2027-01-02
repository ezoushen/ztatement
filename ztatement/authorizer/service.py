"""Bind the owner's first direct account reply to a bot card to one exact zloop request.

zloop opens a request and later takes the decision. Opening a request asks the bot service, by webhook, to start a
ZoZo routine that fetches the card text and posts it unchanged. ZoZo then names the request and copies
the card text back. Everything else comes from the source: the card, its first direct reply, their ids
and times. The reply becomes a statement through the ztatement source and signer, and the pinned
verifier checks it. The service holds no signing key; every failure denies, and ZoZo can only delay.
"""

import asyncio
import json
import re
import secrets
import sqlite3
import time
import unicodedata
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256

import rfc8785

from ztatement.source.config import protocol
from ztatement.statements import check, digest, reference

APPROVE = "核准"
FIELDS = ("zloop_run", "action", "card", "revision", "target")
MAX_TTL = 3600
MIN_ASK = 40
CHAIN_SECONDS = 60
DECISION_SECONDS = 15
ID = "[A-Za-z0-9_-]{1,192}"
FIELD = "[^\x00-\x1f\x7f]{1,256}"
KEY = "[A-Za-z0-9_-]{1,64}"
SAFE_INTEGER = 2**53 - 1
TERMINAL = ("rejected", "expired", "revoked", "invalidated")
TAIPEI = timezone(timedelta(hours=8))
# A bound action in plain words, and what zloop does once it is approved.
ACTIONS = {
    "confirm": (
        "開始執行",
        "zloop 依執行卡（autopilot.md）列出的授權開始執行，直到交付",
    ),
    "take-over": ("接手並繼續", "zloop 接手這個任務，從停下的地方繼續"),
    "allowance": (
        "放寬量測標準",
        "量測結果可以比基準差，或更換量測方式，以上述範圍為限",
    ),
    "recover-evidence": ("補救證據", "zloop 執行一次這個補救動作"),
}
MERGE = ("接手並合併", "zloop 繼續這個任務，審查與檢查通過後自動合併")
# zloop takes a grant that names an open PR as settling what that PR lists as unproven.
MERGE_PR = (
    "接手並合併",
    "GitHub 檢查通過後自動合併；PR 列出的未驗證項目不會擋下合併",
)


class Denied(Exception):
    """A refusal. `code` is the wire error for the zloop role; the reason stays in the process."""

    def __init__(self, reason, code="denied"):
        super().__init__(reason)
        self.code = code


def scalar(value):
    """A target value: a field string, a boolean, or an integer RFC 8785 can carry exactly."""
    return (
        (type(value) is str and re.fullmatch(FIELD, value))
        or type(value) is bool
        or (type(value) is int and abs(value) <= SAFE_INTEGER)
    )


def request_fields(fields):
    """Check the five scope fields. target is null, a string or a flat object of scalars."""
    target = fields.get("target", ...)
    if not (
        set(fields) == set(FIELDS)
        and all(
            type(fields[k]) is str and re.fullmatch(FIELD, fields[k])
            for k in FIELDS
            if k != "target"
        )
        and (
            target is None
            or (type(target) is str and re.fullmatch(FIELD, target))
            or (
                type(target) is dict
                and 0 < len(target) <= 8
                and all(re.fullmatch(KEY, k) and scalar(v) for k, v in target.items())
            )
        )
    ):
        raise Denied("request fields invalid", "invalid_arguments")
    return {k: fields[k] for k in FIELDS}


def _bad_char(text, index):
    """A character that can start or reorder a card line; ZWJ inside an emoji sequence is allowed."""
    c = text[index]
    if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
        return not (
            c == "\u200d"
            and 0 < index < len(text) - 1
            and unicodedata.category(text[index - 1]) in ("So", "Mn", "Sk")
            and unicodedata.category(text[index + 1]) == "So"
        )
    return False


def _space_run(text):
    return any(
        unicodedata.category(a) == "Zs" and unicodedata.category(b) == "Zs"
        for a, b in zip(text, text[1:])
    )


def _collapse_spaces(text):
    out = []
    for c in text:
        if unicodedata.category(c) == "Zs":
            if not out or out[-1] != " ":
                out.append(" ")
        else:
            out.append(c)
    return "".join(out).strip(" ")


def question(ask, fields):
    """Check the plain-language question. On its card no text may start a line of its own or reorder
    one, so the scope's strings get the same check; a request without a question is not held to it."""
    target = fields["target"]
    values = target.values() if type(target) is dict else [target]
    texts = [ask, *(fields[k] for k in FIELDS if k != "target"), *values]
    if (
        not (type(ask) is str and re.fullmatch(FIELD, ask))
        or any(
            _bad_char(text, i)
            for text in texts
            if type(text) is str
            for i in range(len(text))
        )
        or any(_space_run(text) for text in texts[1:] if type(text) is str)
    ):
        raise Denied("ask invalid", "invalid_arguments")
    ask = _collapse_spaces(ask)
    if not ask:
        raise Denied("ask invalid", "invalid_arguments")
    return ask


def shown(value):
    if value is None:
        return "-"
    return value if type(value) is str else rfc8785.dumps(value).decode()


def brief(value):
    """A value as the owner reads it: a long hex digest or id by its first 12 characters."""
    text = shown(value)
    return text[:12] if re.fullmatch("[0-9a-f]{32,64}", text) else text


def merges(target):
    return type(target) is dict and target.get("merge") is True


def scope_words(target):
    """The bound target in plain words. Unknown shapes and strings render as RFC 8785 JSON so nothing
    is hidden or ambiguous."""
    if target is None:
        return "這個任務，只限這一次"
    if type(target) is str:
        return rfc8785.dumps(target).decode()
    keys = set(target)
    if merges(target) and keys in (
        {"repo", "base", "pr", "merge"},
        {"repo", "base", "branch", "merge"},
    ):
        source = (
            f"PR #{shown(target['pr'])}"
            if "pr" in keys
            else f"分支 {shown(target['branch'])}"
        )
        return f"把 {shown(target['repo'])} 的 {source} 合併到 {shown(target['base'])}"
    if keys <= {"dispatch_effort", "review_effort"} and all(
        type(v) is str and "，" not in v for v in target.values()
    ):
        parts = []
        if "dispatch_effort" in target:
            parts.append(f"驗證強度 {shown(target['dispatch_effort'])}")
        if "review_effort" in target:
            parts.append(f"審查強度 {shown(target['review_effort'])}")
        return "，".join(parts)
    if keys == {"choice", "sha256"}:
        return f"{shown(target['choice'])}（{brief(target['sha256'])}）"
    return shown(target)


def task_words(request):
    """The task and its project, from zloop's card path `<project>/.scratch/<task>/autopilot.md`."""
    path = re.fullmatch(
        r"(?:.*/)?([^/]+)/\.scratch/([^/]+)/autopilot\.md", request["card"]
    )
    project, task = path.groups() if path else (request["card"], request["zloop_run"])
    return f"{task}（專案 {project}，版本 {brief(request['revision'])}）"


def ask_card(request):
    """The card of a request with a question. Only that line is the caller's own wording: the action,
    scope and outcome are worded here from the bound fields, so the question cannot restate them."""
    action, target = request["action"], request["target"]
    name, outcome = ACTIONS.get(action, ("其他動作", "zloop 執行這個動作"))
    if action == "take-over" and merges(target):
        name, outcome = MERGE if target.get("pr") is None else MERGE_PR
    expires = datetime.fromtimestamp(request["expires_at"], TAIPEI)
    return "\n".join(
        [
            f"zloop 授權請求 {request['id']}",
            f"zloop 問你: {request['ask']}",
            f"動作: {name}（{action}）",
            f"任務: {task_words(request)}",
            f"範圍: {scope_words(target)}",
            f"核准後: {outcome}。",
            "拒絕後: 不執行，任務停在原地，直到你另外同意。",
            f"期限: {expires:%Y-%m-%d %H:%M}（台北時間）",
            f"只認第一則直接回覆或選項：「{APPROVE}」授權這一次，其他內容即拒絕。",
        ]
    )


def card_text(request):
    """The first line carries the id: a UI reply quotes only the first line to the bot's next run.

    A request without a question keeps the earlier card unchanged: one posted before an upgrade must
    still equal its text."""
    if "ask" in request:
        return ask_card(request)
    expires = datetime.fromtimestamp(request["expires_at"], UTC).strftime(
        "%Y-%m-%d %H:%M:%SZ"
    )
    return "\n".join(
        [
            f"zloop 授權請求 {request['id']}",
            f"動作: {request['action']}",
            f"目標: {shown(request['target'])}",
            f"zloop run: {request['zloop_run']}",
            f"卡片: {request['card']}",
            f"版本: {request['revision']}",
            f"期限: {expires}",
            f"只認對本卡片的第一則直接回覆：「{APPROVE}」授權這一個動作，其他內容即拒絕。",
        ]
    )


async def _stage(reason, pending):
    try:
        return await pending
    except Denied:
        raise
    except Exception:  # noqa: BLE001 - any refusal or outage at this hop denies
        raise Denied(reason) from None


class Authorizer:
    """scope: issuer, conversation, audience and bot of the card. keys: source and signer public keys.
    chain: notify, lookup, sign, status, current and verifier."""

    def __init__(self, path, scope, keys, chain, clock=time.time):
        self.scope, self.keys, self.chain, self.clock = scope, keys, chain, clock
        self.cards = chain.notifier
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, scope TEXT NOT NULL, "
            "request TEXT NOT NULL, state TEXT NOT NULL, notified INTEGER NOT NULL DEFAULT 0, "
            "sid TEXT UNIQUE, ref TEXT, card_id TEXT, card_created INTEGER)"
        )
        self.db.execute("CREATE INDEX IF NOT EXISTS requests_scope ON requests(scope)")

    def _load(self, rid):
        if not (isinstance(rid, str) and re.fullmatch("[0-9a-f]{32}", rid)):
            raise Denied("unknown request", "unknown_request")
        row = self.db.execute(
            "SELECT request, state, sid, ref FROM requests WHERE id=?", (rid,)
        ).fetchone()
        if row is None:
            raise Denied("unknown request", "unknown_request")
        return json.loads(row[0]), row[1], row[2], row[3]

    def _live(self, request):
        if self.clock() >= request["expires_at"]:
            raise Denied("request expired", "expired")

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

    async def _notify(self, rid):
        try:
            await self.cards.notify(rid)
        except Exception:  # noqa: BLE001 - the gate may open again; the request is kept
            return False
        self.db.execute("UPDATE requests SET notified=1 WHERE id=?", (rid,))
        return True

    # zloop: direct, never through a model
    async def open(self, ttl, ask=None, **fields):
        """`ask` is shown on the card only. Like `ttl` it is no part of the scope: a pending request
        for the same five fields is reused with the question it was opened with."""
        fields = request_fields(fields)
        extra = {} if ask is None else {"ask": question(ask, fields)}
        if type(ttl) is not int or not 0 < ttl <= MAX_TTL:
            raise Denied("ttl invalid", "invalid_arguments")
        scope, now = digest(fields), int(self.clock())
        for rid, raw, state, notified in self.db.execute(
            "SELECT id, request, state, notified FROM requests WHERE scope=? "
            "AND state IN ('open', 'approved')",
            (scope,),
        ).fetchall():
            request = json.loads(raw)
            if now >= request["expires_at"]:
                self.db.execute(
                    "UPDATE requests SET state='expired' WHERE id=? AND state=?",
                    (rid, state),
                )
                continue
            if state == "open" and not notified:
                notified = await self._notify(rid)
            return {
                **{k: request[k] for k in ("id", "issued_at", "expires_at")},
                "reused": True,
                "notified": bool(notified),
            }
        request = dict(
            fields,
            id=secrets.token_hex(16),
            issued_at=now,
            expires_at=now + ttl,
            **extra,
        )
        # Only the question gives way to the card's limit, visibly; a bound value is never cut.
        while len(request.get("ask", "")) > MIN_ASK and not self.cards.fits(
            card_text(request)
        ):
            request["ask"] = request["ask"].removesuffix("…")[:-1] + "…"
        if not self.cards.fits(card_text(request)):
            raise Denied("card text too long", "card_too_long")
        self.db.execute(
            "INSERT INTO requests (id, scope, request, state) VALUES (?, ?, ?, 'open')",
            (request["id"], scope, json.dumps(request, sort_keys=True)),
        )
        return {
            **{k: request[k] for k in ("id", "issued_at", "expires_at")},
            "reused": False,
            "notified": await self._notify(request["id"]),
        }

    async def decision(self, request, **fields):
        stored, state, sid, ref = self._load(request)
        fields = request_fields(fields)
        answer = {"request": request}
        if digest(fields) != digest({k: stored[k] for k in FIELDS}):
            return answer | {"decision": "mismatch"}
        if state in TERMINAL:
            return answer | {"decision": state}
        # A consumed request names its statement, so zloop can tell its own lost approval from a
        # replay. It is re-checked first: a statement revoked or edited since is never handed back.
        if state != "consumed" and self.clock() >= stored["expires_at"]:
            self._transition(request, state, "expired")
            return answer | {"decision": "expired"}
        if state == "open":
            return answer | {"decision": "pending"}
        try:
            async with asyncio.timeout(DECISION_SECONDS):
                source, signer = await self._recheck(sid, ref)
        except Exception:  # noqa: BLE001 - an outage is retryable and never approves
            raise Denied("re-check unavailable", "unavailable") from None
        # The signer's status includes the source; an inactive source means edited or deleted.
        if not source or not signer:
            final = "invalidated" if not source else "revoked"
            self._transition(request, state, final)
            return answer | {"decision": final}
        if state == "approved":
            self._transition(request, "approved", "consumed")
        return answer | {
            "decision": "approved" if state == "approved" else "consumed",
            "statement": sid,
            "origin": "account-only",
            "human_presence_proved": False,
        }

    async def _recheck(self, sid, ref):
        challenge = secrets.token_hex(32)
        current = check(
            self.keys["source"],
            "current",
            await self.chain.current(ref, sid, challenge),
        )
        if (
            current
            != {"ref": ref, "sid": sid, "challenge": challenge}
            | {"active": current.get("active")}
            or type(current["active"]) is not bool
        ):
            raise ValueError("stale source reply")
        challenge = secrets.token_hex(32)
        status = check(
            self.keys["signer"], "status", await self.chain.status(sid, challenge)
        )
        if (
            status
            != {"sid": sid, "challenge": challenge} | {"active": status.get("active")}
            or type(status["active"]) is not bool
        ):
            raise ValueError("stale signer reply")
        return current["active"], status["active"]

    # ZoZo: an untrusted relay
    def card(self, request):
        stored, state, _, _ = self._load(request)
        self._live(stored)
        if state != "open":
            raise Denied(f"request is {state}", "not_open")
        return {"request": request, "text": card_text(stored)}

    async def submit(self, request, card):
        stored, state, _, _ = self._load(request)
        if state != "open":
            raise Denied(f"request is {state}", "not_open")
        self._live(stored)
        text = card_text(stored)
        if card != text:
            raise Denied("card text differs from the request", "card_changed")
        try:
            async with asyncio.timeout(CHAIN_SECONDS):
                found, statement, checked, live = await self._statement(text, stored)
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
        card_id, created = found.get("id"), found.get("issued")
        if not (
            type(card_id) is str and re.fullmatch(ID, card_id) and type(created) is int
        ):
            raise Denied("source card malformed")
        # Only the source's id and time are used; text, bot and conversation come from here.
        expected = protocol.expected_card(self.scope, card_id, text, created)
        context = body["context"]
        if context.get("replyTo") != card_id or context.get("parentDigest") != digest(
            expected
        ):
            raise Denied("reply is not to this request's card")
        if not stored["issued_at"] <= created <= body["issued"] < stored["expires_at"]:
            raise Denied("reply outside the request window")
        if not body["issued"] <= int(self.clock()) < body["expires"]:
            raise Denied("statement outside its 300 s window")
        self._live(stored)
        # The first direct reply decides: a verified reply other than the phrase rejects for good.
        final = "approved" if body["text"] == APPROVE else "rejected"
        self._transition(
            request,
            "open",
            final,
            sid=sid,
            ref=reference(body),
            card_id=card_id,
            card_created=created,
        )
        return {"state": final, "request": request}

    async def _statement(self, text, stored):
        chain = self.chain
        query = sha256(text.encode()).hexdigest(), stored["issued_at"]
        found = await _stage(
            "source refused", chain.lookup(*query, stored["expires_at"])
        )
        statement = await _stage("signer refused", chain.sign(found["source"]))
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
        return found["card"], statement, checked, live
