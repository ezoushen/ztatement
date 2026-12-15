"""Issuer boundary. Only the trusted message service may construct a committed event."""

from statements import digest, require, seal, validate


def attest(event, key):
    require(
        event["channel"]
        in ("interactive-web", "interactive-app", "interactive-card", "account-record")
    )
    require(event["authenticated"] is True and event["deleted"] is False)
    body = event["snapshot"]
    validate(body)
    origin = "account-only" if event["channel"] == "account-record" else "interactive"
    require(body["context"].get("origin") == origin)
    require(
        event["principal"] == body["subject"]
        and event["conversation"] == body["conversation"]
    )
    require(body["revision"] == 1 and event["originalDigest"] == digest(body))
    if event["reply"] or event["channel"] == "interactive-card":
        require(
            body["context"].get("replyTo") == event["parentId"] and event["parentId"]
        )
        require(body["context"].get("parentDigest") == digest(event["parentSnapshot"]))
        if event["channel"] == "interactive-card":
            require(
                body["context"].get("option") == event["selected"] and event["selected"]
            )
    return seal(key, "source", body)


def rakazo_snapshot(row, *, issuer, subject, conversation, audience, key):
    """Trusted host only. Read an immutable, authenticated, plain-text message projection.
    'text' must be decoded by the host from the original blocks, never from a bot relay.
    """
    require(
        row["role"] == "user"
        and row["authorUserId"] == subject
        and row["threadId"] == conversation
    )
    require(row["botId"] is None and row["replyToMessageId"] is None)
    nonce = row["clientNonce"]
    require(nonce is None or (type(nonce) is str and not nonce.startswith("api:")))
    require(row["original"] is True and row["deleted"] is False)
    body = {
        "issuer": issuer,
        "subject": subject,
        "conversation": conversation,
        "id": row["id"],
        "revision": 1,
        "text": row["text"],
        "context": {"origin": "account-only"},
        "audience": audience,
        "issued": row["createdAt"],
        "expires": row["createdAt"] + 300,
    }
    validate(body)
    return seal(key, "source", body)
