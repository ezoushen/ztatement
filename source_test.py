import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_adapter import RakazoSource
from statements import check, digest, reference


def row(mid, text, now, parent=None):
    return {
        "id": mid,
        "threadId": "room",
        "role": "user",
        "authorUserId": "person",
        "botId": None,
        "clientNonce": None,
        "replyToMessageId": parent,
        "original": True,
        "deleted": False,
        "createdAt": now,
        "blocks": [{"kind": "text", "text": text}],
        "replyQuote": None,
        "replyQuotes": None,
    }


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
    for mid, original in rows.items():
        for change in (
            {"clientNonce": "api:x"},
            {"botId": "x"},
            {"role": "assistant"},
            {"original": False},
            {"deleted": True},
            {"threadId": "x"},
            {"authorUserId": "x"},
            {"id": "x"},
            {"replyToMessageId": "b"},
            {"replyQuote": "partial"},
            {"blocks": []},
            {"blocks": [{"kind": "file"}]},
        ):
            rows[mid] = original | change
            try:
                src.proof("b")
            except ValueError:
                continue
            raise AssertionError(change)
        rows[mid] = original | {"blocks": [{"kind": "text", "text": "changed"}]}
        assert not src.current("b", reference(body), digest(body))
        rows[mid] = original
    print("PASS exact text, account-only reply, parent and child provenance, mutation")
