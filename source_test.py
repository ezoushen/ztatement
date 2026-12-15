import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_adapter import RakazoSource
from statements import check, digest, reference


def row(mid, text, now, parent=None):
    return dict(
        id=mid,
        threadId="room",
        role="user",
        authorUserId="person",
        botId=None,
        clientNonce=None,
        replyToMessageId=parent,
        original=True,
        deleted=False,
        createdAt=now,
        blocks=[{"kind": "text", "text": text}],
        replyQuote=None,
        replyQuotes=None,
    )


if __name__ == "__main__":
    key = Ed25519PrivateKey.generate()
    rows = {"a": row("a", " 計畫\n", 1), "b": row("b", "好", 2, "a")}
    src = RakazoSource(rows.__getitem__, key, "lab", "person", "room", "lab-t3")
    body = check(key.public_key(), "source", src.proof("b"))
    assert body["context"] == {
        "origin": "account-only",
        "replyTo": "a",
        "parentDigest": digest(src.proof("a")["body"]),
    }
    assert src.proof("a")["body"]["text"] == " 計畫\n"
    for mid in rows:
        original = rows[mid]
        for change in (
            dict(clientNonce="api:x"),
            dict(botId="x"),
            dict(role="assistant"),
            dict(original=False),
            dict(deleted=True),
            dict(threadId="x"),
            dict(authorUserId="x"),
            dict(id="x"),
            dict(replyToMessageId="b"),
            dict(replyQuote="partial"),
            dict(blocks=[]),
            dict(blocks=[{"kind": "file"}]),
        ):
            rows[mid] = original | change
            try:
                src.proof("b")
            except ValueError:
                continue
            raise AssertionError(change)
        rows[mid] = original | dict(blocks=[{"kind": "text", "text": "changed"}])
        assert not src.current("b", reference(body), digest(body))
        rows[mid] = original
    print("PASS exact text, account-only reply, parent and child provenance, mutation")
