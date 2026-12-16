"""Two independent collectors using identical message IDs."""

import ssl
import time
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.support.https import certificate
from ztatement.runtime.delivery import SNAPSHOT, destination
from ztatement.runtime.observations import DOMAIN, scope
from ztatement.statements import seal


def identity(path):
    path.mkdir(exist_ok=True)
    certificate(path, common_name=path.name)
    cert = path / "server.pem"
    pin = sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    return {"cert": str(cert), "key": str(path / "server.key"), "peer": pin}


def fixture(root):
    now = int(time.time())
    local = identity(root)
    bundle = root / "peers.pem"
    tls = {
        "bind": "127.0.0.1",
        "port": 0,
        "direct": True,
        "ca": str(bundle),
        "cert": local["cert"],
        "key": local["key"],
    }
    registry = {}
    store = {"directory": str(root), "audience": "demo", "sources": registry}
    keys, clients = {}, {}
    for name in ("alpha", "beta"):
        ident = identity(root / name)
        with bundle.open("ab") as output:
            output.write(Path(ident["cert"]).read_bytes())
        keys[name] = Ed25519PrivateKey.generate()
        registry[name] = {
            "public": keys[name].public_key().public_bytes_raw().hex(),
            "space": "s",
            "subject": "u",
            "peer": ident["peer"],
            "address": "127.0.0.1",
        }
        clients[name] = ident | {
            "host": tls["bind"],
            "ca": local["cert"],
            "peer": local["peer"],
        }
    query = {
        "messageId": "same",
        "replyTo": "",
        "textSha256": sha256(b"hello").hexdigest(),
    }

    def signed(name, cursor=1, audience="demo", issued=now):
        group = {"group": "g", "thread": "t"}
        cfg = registry[name] | group | {"audience": audience, "collector": name}
        receipt = seal(
            keys[name], DOMAIN, query | {"seq": 1, "created": now, "scope": scope(cfg)}
        )
        return seal(
            keys[name],
            SNAPSHOT,
            group
            | {
                "scope": scope(cfg),
                "destination": destination(cfg),
                "issued": issued,
                "cursor": cursor,
                "receipts": [receipt] if cursor == 1 else [],
            },
        )

    return store, tls, clients, query, signed
