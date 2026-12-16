"""Single-use review on a trusted host with an independently enrolled passkey."""

import json
import re
import time
from secrets import token_hex
from threading import Lock
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from webauthn import (
    generate_authentication_options,
    options_to_json,
    verify_authentication_response,
)
from webauthn.helpers import parse_authentication_credential_json
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

from ztatement.approval.acceptance import account_statement, validate_pins
from ztatement.statements import check, digest, require, seal, validate


class Review:
    def __init__(
        self,
        pins,
        owner,
        origin,
        credential_id,
        public_key,
        counter,
        action,
        proof,
        parent=None,
        *,
        clock=time.time,
    ):
        validate_pins(pins)
        require(action in ("approve", "revoke"))
        require(
            re.fullmatch(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]{1,5})?", origin)
        )
        source = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pins["source"]))
        owner_id = owner.public_key().public_bytes_raw().hex()
        require(owner_id not in (pins["source"], pins["signer"]))

        def verified(signed):
            body = check(source, "source", signed)
            validate(body)
            account_statement(body)
            require(
                all(
                    body[k] == pins[k]
                    for k in ("audience", "conversation", "issuer", "subject")
                )
            )
            return body

        body = verified(proof)
        context = body["context"]
        original = None
        if "replyTo" in context:
            require(parent is not None)
            original = verified(parent)
            require(
                original["id"] == context["replyTo"]
                and digest(original) == context["parentDigest"]
            )
            require(
                "replyTo" not in original["context"]
                and original["issued"] <= body["issued"]
            )
        else:
            require(parent is None)
        now = clock()
        self.deadline = now + 60
        self.request = {"sid": digest(body)}
        if action == "approve":
            require(body["issued"] <= now < body["expires"])
            self.deadline = min(self.deadline, body["expires"])
            self.request["signer"] = pins["signer"]
        self.display = json.loads(
            json.dumps(
                {
                    "action": action,
                    "statement": body,
                    "parent": original,
                    "sid": self.request["sid"],
                    "owner": owner_id,
                    "signer": pins["signer"],
                    "source": pins["source"],
                }
            )
        )
        self.challenge = bytes.fromhex(
            digest(["ztatement/owner-review/1", self.display, token_hex(32)])
        )
        self.rp = urlsplit(origin).hostname
        self.options = json.loads(
            options_to_json(
                generate_authentication_options(
                    rp_id=self.rp,
                    challenge=self.challenge,
                    timeout=60000,
                    allow_credentials=[PublicKeyCredentialDescriptor(id=credential_id)],
                    user_verification=UserVerificationRequirement.REQUIRED,
                )
            )
        )
        self.origin, self.credential_id, self.public_key, self.counter = (
            origin,
            credential_id,
            public_key,
            counter,
        )
        self.clock, self.action, self.owner = clock, action, owner
        self.lock = Lock()

    def finish(self, response):
        require(self.lock.acquire(blocking=False))
        require(self.clock() < self.deadline)
        credential = parse_authentication_credential_json(response)
        require(credential.raw_id == self.credential_id)
        client = json.loads(credential.response.client_data_json)
        require(client.get("crossOrigin", False) is False and "topOrigin" not in client)
        result = verify_authentication_response(
            credential=credential,
            expected_challenge=self.challenge,
            expected_rp_id=self.rp,
            expected_origin=self.origin,
            credential_public_key=self.public_key,
            credential_current_sign_count=self.counter,
            require_user_verification=True,
        )
        require(result.user_verified and self.clock() < self.deadline)
        return seal(self.owner, self.action, self.request), result.new_sign_count
