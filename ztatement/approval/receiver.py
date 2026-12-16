"""The recipient verifies both signatures and makes its own local authorization decision."""

import sqlite3
from secrets import token_hex

from ztatement.statements import check, digest, reference, require, validate


class AlreadyReceived(ValueError):
    pass


class Receiver:
    def __init__(self, path, signer_key, source_key, identity, audience, clock):
        self.signer_key, self.source_key = signer_key, source_key
        self.identity, self.audience, self.clock = identity, audience, clock
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS tasks(ref TEXT PRIMARY KEY, sid TEXT UNIQUE, plan TEXT UNIQUE, state TEXT)"
        )

    async def live(self, sid, status):
        nonce = token_hex(32)
        body = check(self.signer_key, "status", await status(sid, nonce))
        require(
            body == {"sid": sid, "challenge": nonce, "active": True}
            and body["active"] is True
        )

    async def receive(self, envelope, status, policy, workflow):
        signed = check(self.signer_key, "statement", envelope)
        body = check(self.source_key, "source", signed["source"])
        validate(body)
        sid = digest(body)
        require(
            signed["sid"] == sid and (body["issuer"], body["subject"]) == self.identity
        )
        require(
            body["audience"] == self.audience
            and body["issued"] <= self.clock() < body["expires"]
        )
        plan = policy(body)
        await self.live(sid, status)
        require(body["issued"] <= self.clock() < body["expires"])
        with self.db:
            inserted = self.db.execute(
                "INSERT OR IGNORE INTO tasks VALUES(?,?,?,'RUNNING')",
                (reference(body), sid, digest(plan)),
            ).rowcount
            if not inserted:
                raise AlreadyReceived("statement denied")
        state = "UNKNOWN"
        try:

            async def gate():
                require(digest(policy(body)) == digest(plan))
                await self.live(sid, status)
                require(body["issued"] <= self.clock() < body["expires"])

            result = await workflow(plan, gate)
            require(result in ("COMPLETED", "ROLLED_BACK", "FAILED"))
            state = result
            return state
        finally:
            with self.db:
                self.db.execute("UPDATE tasks SET state=? WHERE sid=?", (state, sid))
