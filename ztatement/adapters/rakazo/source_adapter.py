"""Issuer boundary. Only the trusted message service may construct a committed event."""

from ztatement.statements import digest, reference, require, seal, validate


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
    require(row["replyToMessageId"] is None)
    return seal(
        key, "source", _account_body(row, issuer, subject, conversation, audience)
    )


def _account_body(row, issuer, subject, conversation, audience):
    require(
        row["role"] == "user"
        and row["authorUserId"] == subject
        and row["threadId"] == conversation
    )
    require(row["botId"] is None)
    nonce = row["clientNonce"]
    api = row.get("apiAuthorized", False)
    require(type(api) is bool and (nonce is None or type(nonce) is str))
    require(api == bool(nonce and nonce.startswith("api:")))
    require(row["original"] is True and row["deleted"] is False)
    body = {
        "issuer": issuer,
        "subject": subject,
        "conversation": conversation,
        "id": row["id"],
        "revision": 1,
        "text": row["text"],
        "context": {"origin": "api-authorized" if api else "account-only"},
        "audience": audience,
        "issued": row["createdAt"],
        "expires": row["createdAt"] + 300,
    }
    validate(body)
    return body


def card_body(row, *, issuer, bot, conversation, audience):
    """Digest input for a root card posted by the designated bot. A card is never signed itself."""
    require(
        row["role"] == "bot"
        and row["botId"] == bot
        and row["authorUserId"] is None
        and row["threadId"] == conversation
    )
    nonce = row["clientNonce"]
    require(nonce is None or (type(nonce) is str and not nonce.startswith("api:")))
    require(row["replyToMessageId"] is None)
    require(row["original"] is True and row["deleted"] is False)
    body = {
        "issuer": issuer,
        "subject": f"bot:{bot}",
        "conversation": conversation,
        "id": row["id"],
        "revision": 1,
        "text": row["text"],
        "context": {"origin": "bot"},
        "audience": audience,
        "issued": row["createdAt"],
        "expires": row["createdAt"] + 300,
    }
    validate(body)
    return body


class RakazoSource:
    """Host-supplied lookup scoped to one authenticated Space and committed snapshot.

    With card_bot set, a reply's parent must be that bot's root card instead of the account's own message.
    """

    def __init__(
        self, read, key, issuer, subject, conversation, audience, card_bot=None
    ):
        self.read, self.key, self.card_bot = read, key, card_bot
        self.scope = {
            "issuer": issuer,
            "subject": subject,
            "conversation": conversation,
            "audience": audience,
        }

    def _message(self, mid):
        row = self.read(mid)
        require(
            row["id"] == mid
            and row["replyQuote"] is None
            and row["replyQuotes"] is None
        )
        blocks = row["blocks"]
        require(type(blocks) is list and len(blocks) == 1)
        block = blocks[0]
        require(set(block) == {"kind", "text"} and block["kind"] == "text")
        return row | {"text": block["text"]}

    def body(self, mid):
        row = self._message(mid)
        parent = row["replyToMessageId"]
        body = _account_body(row, **self.scope)
        if parent is not None:
            require(parent != mid)
            record = self._message(parent)
            require(record["replyToMessageId"] is None)
            if self.card_bot is None:
                original = _account_body(record, **self.scope)
            else:
                original = self.card(parent)
            require(original["issued"] <= body["issued"])
            body["context"].update(replyTo=parent, parentDigest=digest(original))
        validate(body)
        return body

    def card(self, mid):
        """The designated bot's root card as digest input. It is never signed itself."""
        require(self.card_bot is not None)
        record = self._message(mid)
        require(record["replyToMessageId"] is None)
        scope = {k: self.scope[k] for k in ("issuer", "conversation", "audience")}
        return card_body(record, bot=self.card_bot, **scope)

    def proof(self, mid):
        return seal(self.key, "source", self.body(mid))

    def current(self, mid, ref, sid):
        try:
            body = self.proof(mid)["body"]
            return reference(body) == ref and digest(body) == sid
        except (KeyError, TypeError, ValueError):
            return False


def expected_card(scope, card_id, text, created):
    row = {
        "role": "bot",
        "botId": scope["bot"],
        "authorUserId": None,
        "clientNonce": None,
        "threadId": scope["conversation"],
        "id": card_id,
        "text": text,
        "createdAt": created,
        "original": True,
        "deleted": False,
        "replyToMessageId": None,
    }
    return card_body(
        row,
        bot=scope["bot"],
        **{k: scope[k] for k in ("issuer", "conversation", "audience")},
    )
