"""Disposable two-host transport rehearsal. Never opens a production feed."""

import asyncio
import ipaddress
import json
import os
import socket
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path[:0] = [str(Path.cwd()), str(Path.cwd() / "vendor")]
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ztatement.runtime.watcher_runtime import publish, receiver


def identity(root, addr):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    name = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, "ztatement temporary test")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(addr))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (root / "local.key").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return cert.public_bytes(pem).decode()


def check(role, addr, root):
    assert os.geteuid() != 0 and role == Path("ROLE").read_text().strip()
    assert ipaddress.ip_address(addr) in ipaddress.ip_network("100.64.0.0/10")
    cert = identity(root, addr)
    (root / "local.pem").write_text(cert)
    info = {"cert": cert}
    if role == "source":
        key = Ed25519PrivateKey.generate()
        info["public"] = key.public_key().public_bytes_raw().hex()
    print(json.dumps(info), flush=True)
    config = json.loads(input())
    (root / "peer.pem").write_text(config["peer"])
    peer = x509.load_pem_x509_certificate(config["peer"].encode())
    tls = {
        "peer": peer.fingerprint(hashes.SHA256()).hex(),
        "key": str(root / "local.key"),
        "cert": str(root / "local.pem"),
        "ca": str(root / "peer.pem"),
        "port": 8445,
    }
    store = {
        "space": "synthetic",
        "subject": "synthetic-owner",
        "collector": "test-service",
        "directory": str(root),
        "public": config["public"],
        "audience": "lab-only",
    }
    if role == "receiver":
        tls["bind"] = addr
        cfg = {
            "store": store,
            "tls": tls,
            "mcp": {
                "auth": config["auth"],
                "peers": config["peers"],
                "port": 8443,
                "group": "g",
                "thread": "t",
            },
        }
        asyncio.run(receiver(cfg))
    else:
        tls["host"] = config["host"]
        assert ipaddress.ip_address(tls["host"]) in ipaddress.ip_network(
            "100.64.0.0/10"
        )
        try:
            with socket.create_connection((tls["host"], tls["port"]), timeout=5):
                print("PASS temporary source TCP connection", flush=True)
        except OSError as exc:
            print("BLOCKED source TCP", type(exc).__name__, flush=True)
            sys.exit(3)
        now = int(time.time())
        store["activatedAt"] = now - 60

        def request(q):
            if q["op"] == "groups":
                return [
                    {
                        "spaceId": "synthetic",
                        "threadId": "t",
                        "groupId": "g",
                        "memberUserId": None,
                        "botId": None,
                        "cursor": 0,
                        "threadCreatedAt": now - 5,
                    }
                ]
            assert q == {
                "op": "batch",
                "thread": "t",
                "group": "g",
                "after": -1,
                "through": 0,
            }
            return {
                "cursor": 0,
                "events": [
                    {
                        "type": "thread.message.created",
                        "seq": 0,
                        "spaceId": "synthetic",
                        "threadId": "t",
                        "createdAt": datetime.fromtimestamp(now, UTC).isoformat(),
                        "payload": {
                            "messageId": "sample",
                            "role": "user",
                            "author": {"id": "synthetic-owner"},
                            "blocks": [{"kind": "text", "text": "temporary mesh test"}],
                        },
                    }
                ],
            }

        for _ in range(2):
            ack = {}
            asyncio.run(publish({"store": store, "tls": tls}, key, request, ack))
            assert [item[0] for item in ack.values()] == [0]
        print("PASS temporary source sent and retried", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory() as folder:
        check(sys.argv[1], sys.argv[2], Path(folder))
