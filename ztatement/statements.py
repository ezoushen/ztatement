"""Generic statement protocol. Trust keys are supplied by the host, never by a caller."""

import re
import sqlite3
import time
from hashlib import sha256
from secrets import token_hex

import rfc8785


def require(ok):
    if not ok:
        raise ValueError("statement denied")


def digest(value):
    return sha256(rfc8785.dumps(value)).hexdigest()


def message(domain, body):
    return (
        ("personal-statement/1/" + domain).encode("ascii") + b"\0" + rfc8785.dumps(body)
    )


def seal(key, domain, body):
    return {"body": body, "signature": key.sign(message(domain, body)).hex()}


def check(key, domain, signed):
    require(type(signed) is dict and set(signed) == {"body", "signature"})
    require(re.fullmatch("[0-9a-f]{128}", signed["signature"]))
    key.verify(bytes.fromhex(signed["signature"]), message(domain, signed["body"]))
    return signed["body"]


def validate(body):
    require(
        set(body)
        == {
            "issuer",
            "subject",
            "conversation",
            "id",
            "revision",
            "text",
            "context",
            "audience",
            "issued",
            "expires",
        }
    )
    for name in ("issuer", "subject", "conversation", "id", "audience"):
        require(
            type(body[name]) is str
            and re.fullmatch("[A-Za-z0-9_:.@/-]{1,192}", body[name])
        )
    require(
        type(body["text"]) is str
        and body["text"].strip()
        and len(rfc8785.dumps(body)) <= 131072
    )
    require(type(body["context"]) is dict)
    require(
        all(
            type(body[k]) is int and body[k] > 0
            for k in ("revision", "issued", "expires")
        )
    )
    require(0 < body["expires"] - body["issued"] <= 300)


def reference(body):
    return digest([body[k] for k in ("issuer", "subject", "conversation", "id")])


class Signer:
    def __init__(
        self,
        path,
        key,
        source_key,
        owner_key,
        identity,
        current,
        clock=lambda: int(time.time()),
    ):
        self.key, self.source_key, self.owner_key = key, source_key, owner_key
        self.identity, self.current, self.clock = identity, current, clock
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS records(ref TEXT PRIMARY KEY, sid TEXT UNIQUE, state TEXT)"
        )

    def sign(self, proof):
        body = check(self.source_key, "source", proof)
        validate(body)
        require((body["issuer"], body["subject"]) == self.identity)
        ref, sid = reference(body), digest(body)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(self.current(ref, sid) is True)
            require(body["issued"] <= self.clock() < body["expires"])
            self.db.execute(
                "INSERT OR IGNORE INTO records VALUES(?,?,'active')", (ref, sid)
            )
            require(
                self.db.execute(
                    "SELECT sid,state FROM records WHERE ref=?", (ref,)
                ).fetchone()
                == (sid, "active")
            )
            return seal(self.key, "statement", {"source": proof, "sid": sid})

    def status(self, sid, challenge):
        require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (sid, challenge)))
        row = self.db.execute(
            "SELECT ref,state FROM records WHERE sid=?", (sid,)
        ).fetchone()
        require(row)
        active = row[1] == "active" and self.current(row[0], sid) is True
        return seal(
            self.key, "status", {"sid": sid, "challenge": challenge, "active": active}
        )

    def revoke(self, proof):
        request = check(self.owner_key, "revoke", proof)
        require(
            set(request) == {"sid"} and re.fullmatch("[a-f0-9]{64}", request["sid"])
        )
        with self.db:
            require(
                self.db.execute(
                    "UPDATE records SET state='revoked' WHERE sid=?", (request["sid"],)
                ).rowcount
                == 1
            )
        return {"revoked": True}

    def verify(self, statement):
        envelope = check(self.key.public_key(), "statement", statement)
        body = check(self.source_key, "source", envelope["source"])
        require(digest(body) == envelope["sid"])
        status = self.status(envelope["sid"], token_hex(32))
        return seal(
            self.key,
            "verification",
            {
                "sid": envelope["sid"],
                "checked": self.clock(),
                "sourceActive": status["body"]["active"],
                "withinWindow": body["issued"] <= self.clock() < body["expires"],
            },
        )
