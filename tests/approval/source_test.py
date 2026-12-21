import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.support.messages import row
from ztatement.adapters.rakazo.source_adapter import RakazoSource, card_body
from ztatement.statements import check, digest, reference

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

    bot = {"role": "bot", "authorUserId": None, "botId": "zozo"}
    cards = {"c": row("c", "卡片", 1) | bot, "r": row("r", "核准", 2, "c")}
    src = RakazoSource(
        cards.__getitem__, key, "lab", "person", "room", "lab-t3", "zozo"
    )
    body = check(key.public_key(), "source", src.proof("r"))
    scope = {"issuer": "lab", "conversation": "room", "audience": "lab-t3"}
    card = card_body(cards["c"] | {"text": "卡片"}, bot="zozo", **scope)
    assert body["context"] == {
        "origin": "account-only",
        "replyTo": "c",
        "parentDigest": digest(card),
    }
    assert card["subject"] == "bot:zozo" and card["context"] == {"origin": "bot"}
    stock = RakazoSource(cards.__getitem__, key, "lab", "person", "room", "lab-t3")
    for denied, mid in ((stock, "r"), (src, "c")):
        try:
            denied.proof(mid)
        except ValueError:
            continue
        raise AssertionError(mid)
    for mid, change in (
        ("c", {"botId": "other-bot"}),
        ("c", {"authorUserId": "person"}),
        ("c", {"role": "user", "authorUserId": "person", "botId": None}),
        ("c", {"clientNonce": "api:x"}),
        ("c", {"threadId": "x"}),
        ("c", {"replyToMessageId": "r"}),
        ("c", {"original": False}),
        ("c", {"createdAt": 3}),
        ("r", bot),
        ("r", {"clientNonce": "api:x", "apiAuthorized": True} | bot),
        ("r", {"authorUserId": "x"}),
        ("r", {"replyQuote": "核准"}),
    ):
        original = cards[mid]
        cards[mid] = original | change
        try:
            src.proof("r")
        except ValueError:
            cards[mid] = original
            continue
        raise AssertionError((mid, change))
    cards["c"] = cards["c"] | {"blocks": [{"kind": "text", "text": "改過"}]}
    assert not src.current("r", reference(body), digest(body))
    print(
        "PASS designated bot root card as parent, bot and API replies refused, card revision"
    )
