"""Synthetic feasibility test only. No incoming connection or persistent trust."""

import json
import sqlite3
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.messages import row
from ztatement.adapters.rakazo.source_adapter import RakazoSource
from ztatement.statements import check, digest, seal, validate


def run(path):
    key = Ed25519PrivateKey.generate()
    created = 1800000000
    end = created + 14 * 86400
    sample = row("m1", "synthetic text", created)
    src = RakazoSource(
        {"m1": sample}.__getitem__, key, "lab", "person", "room", "lab-t3"
    )
    body = src.body("m1")
    assert body["expires"] == created + 300
    try:
        validate(body | {"expires": end})
    except ValueError:
        pass
    else:
        raise AssertionError("14-day action accepted")
    receipt = seal(key, "observation", {"digest": digest(body), "until": end})
    db = sqlite3.connect(path)
    db.execute(
        "create table observations(id text primary key, receipt text, until integer)"
    )
    for _ in range(2):
        db.execute(
            "insert or ignore into observations values (?,?,?)",
            ("m1", json.dumps(receipt), end),
        )
    db.commit()
    db.close()
    db = sqlite3.connect(path)

    def lookup(now):
        return db.execute(
            "select receipt from observations where until>?", (now,)
        ).fetchall()

    [(data,)] = lookup(end - 1)
    assert "synthetic text" not in data
    saved = json.loads(data)
    record = check(key.public_key(), "observation", saved)
    assert record["digest"] == digest(body) and record["until"] == end
    assert record["digest"] != digest(body | {"text": "edited"})
    try:
        check(key.public_key(), "statement", saved)
    except InvalidSignature:
        pass
    else:
        raise AssertionError("receipt accepted as statement")
    assert not lookup(end)
    assert db.execute("delete from observations where until<=?", (end,)).rowcount == 1
    db.commit()
    assert not db.execute("select * from observations").fetchall()
    db.close()
    print(
        "PASS synthetic signed digest, deduplication, SQLite reopen, changed text mismatch, simulated 14-day expiry and logical deletion, separate 300s statement window"
    )


with TemporaryDirectory() as tmp:
    run(Path(tmp) / "test.db")
