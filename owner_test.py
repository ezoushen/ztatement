"""Isolated WebAuthn protocol fixtures. No browser, live enrollment or real UV."""

import json
import sys
import time
from hashlib import sha256
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url as encode
from webauthn.helpers.exceptions import WebAuthnException

sys.path.insert(0, str(Path(__file__).resolve().parent))
from owner_review import Review
from statements import check, digest


def exercise(pins, owner, proof, parent):
    credential = ec.generate_private_key(ec.SECP256R1())
    xy = credential.public_key().public_numbers()
    public = cbor2.dumps(
        {1: 2, 3: -7, -1: 1, -2: xy.x.to_bytes(32), -3: xy.y.to_bytes(32)}
    )
    origin = "https://review.invalid"
    now = int(time.time())

    def begin(action="approve", source=proof, context=parent):
        return Review(
            pins,
            owner,
            origin,
            b"fixture",
            public,
            0,
            action,
            source,
            context,
            clock=lambda: now,
        )

    def response(
        review, flags=5, site=origin, rp="review.invalid", cid=b"fixture", cross=False
    ):
        client = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": review.options["challenge"],
                "origin": site,
                "crossOrigin": cross,
            }
        ).encode()
        data = sha256(rp.encode()).digest() + bytes([flags]) + bytes(4)
        sig = credential.sign(data + sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "type": "public-key",
            "id": encode(cid),
            "rawId": encode(cid),
            "response": {
                "clientDataJSON": encode(client),
                "authenticatorData": encode(data),
                "signature": encode(sig),
            },
        }

    def denied(fn, *args):
        try:
            fn(*args)
        except (ValueError, WebAuthnException):
            return
        raise AssertionError("review unexpectedly accepted")

    denied(begin, "approve", proof, None)
    denied(begin, "approve", proof, proof)
    denied(begin, "sign")
    for change in (
        {"flags": 1},
        {"flags": 4},
        {"site": "https://other.invalid"},
        {"rp": "other.invalid"},
        {"cid": b"other"},
        {"cross": True},
    ):
        trial = begin()
        denied(trial.finish, response(trial, **change))
        denied(trial.finish, response(trial))
    review = begin()
    assert review.options["userVerification"] == "required"
    assert review.display["parent"] == parent["body"]
    assertion = response(review)
    denied(begin("revoke").finish, assertion)
    denied(begin().finish, assertion)
    approval, count = review.finish(assertion)
    assert count == 0
    sid = digest(proof["body"])
    assert check(owner.public_key(), "approve", approval) == {
        "signer": pins["signer"],
        "sid": sid,
    }
    denied(review.finish, assertion)
    expiry = begin()
    now += 61
    denied(expiry.finish, response(expiry))
    now += 300
    denied(begin)
    revoke = begin("revoke")
    receipt, _ = revoke.finish(response(revoke))
    assert check(owner.public_key(), "revoke", receipt) == {"sid": sid}
    print(
        "PASS synthetic WebAuthn approval and revocation, parent, UV/UP, origin, RP, credential, operation, replay, timeout"
    )
    return approval, receipt
