"""Synthetic browser responses for the isolated owner endpoint. No human UV."""

import json
from hashlib import sha256
from secrets import token_hex

import cbor2
import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import base64url_to_bytes as decode
from webauthn.helpers import bytes_to_base64url as encode

from ztatement.approval.owner_portal import portal


def reviewer(root, pins, owner, proofs, signer):
    credential = ec.generate_private_key(ec.SECP256R1())
    xy = credential.public_key().public_numbers()
    cose = cbor2.dumps(
        {1: 2, 3: -7, -1: 1, -2: xy.x.to_bytes(32), -3: xy.y.to_bytes(32)}
    )
    cid = b"synthetic-passkey"
    origin = "https://review.invalid:8444"
    rp = sha256(b"review.invalid").digest()
    record = root / "passkey.json"

    async def ceremony(action):
        ticket = token_hex(32)
        app = portal(action, ticket, origin, record, pins, owner, proofs, root, signer)
        headers = {"Authorization": "Bearer " + ticket, "Origin": origin}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=origin
        ) as http:
            page = await http.get("/")
            assert (
                page.status_code == 200
                and "NONCE" not in page.text
                and ticket not in page.text
            )
            assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
            assert (await http.post("/begin", json={})).status_code == 403
            start = await http.post("/begin", headers=headers, json={})
            assert start.status_code == 200, start.text
            data = start.json()
            assert data["display"]["action"] == action
            if action != "enroll":
                assert data["display"]["parent"] == proofs["parent"]["body"]
            register = action == "enroll"
            client = json.dumps(
                {
                    "type": "webauthn.create" if register else "webauthn.get",
                    "challenge": encode(decode(data["options"]["challenge"])),
                    "origin": origin,
                    "crossOrigin": False,
                }
            ).encode()
            response = {"clientDataJSON": encode(client)}
            if register:
                auth = (
                    rp
                    + bytes([69])
                    + bytes(4)
                    + bytes(16)
                    + len(cid).to_bytes(2)
                    + cid
                    + cose
                )
                response["attestationObject"] = encode(
                    cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
                )
            else:
                counter = 1 if action == "approve" else 2
                auth = rp + bytes([5]) + counter.to_bytes(4)
                response.update(
                    authenticatorData=encode(auth),
                    signature=encode(
                        credential.sign(
                            auth + sha256(client).digest(), ec.ECDSA(hashes.SHA256())
                        )
                    ),
                )
            packet = {
                "type": "public-key",
                "id": encode(cid),
                "rawId": encode(cid),
                "response": response,
            }
            result = await http.post("/finish", headers=headers, json=packet)
            assert result.status_code == 200, result.text
            assert (
                await http.post("/finish", headers=headers, json=packet)
            ).status_code == 403
            assert (
                json.loads(record.read_bytes())["counter"]
                == {"enroll": 0, "approve": 1, "revoke": 2}[action]
            )

    return ceremony
