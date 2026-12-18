"""Scope shared by the isolated acceptance signer and reader."""

import re

from ztatement.statements import require


def validate_pins(pins):
    require(
        set(pins)
        == {
            "profile",
            "issuer",
            "subject",
            "conversation",
            "audience",
            "signer",
            "source",
        }
    )
    require(pins["profile"] in ("acceptance", "account-only"))
    for name in ("issuer", "subject", "conversation", "audience"):
        require(re.fullmatch("[A-Za-z0-9_:.@/-]{1,192}", pins[name]))
    for name in ("signer", "source"):
        require(re.fullmatch("[0-9a-f]{64}", pins[name]))
    require(pins["source"] != pins["signer"])


def account_statement(body):
    context = body["context"]
    require(
        body["revision"] == 1
        and context["origin"] in ("account-only", "api-authorized")
    )
    if len(context) > 1:
        require(set(context) == {"origin", "replyTo", "parentDigest"})
        require(re.fullmatch("[A-Za-z0-9_:.@/-]{1,192}", context["replyTo"]))
        require(
            context["replyTo"] != body["id"]
            and re.fullmatch("[0-9a-f]{64}", context["parentDigest"])
        )


def account_only_statement(body):
    """A plain account reply to a card. API-delegated and unreferenced messages are refused."""
    account_statement(body)
    require(
        body["context"]["origin"] == "account-only" and "replyTo" in body["context"]
    )
