"""Negative and positive controls for independent public identity checks."""

import ssl
import sys
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_pair import check_pair
from launch import check_network
from provision import prepare


def network(source, receiver):
    tx = {
        "feed": {"socket": "/run/ztatement/space-provider.sock", "uid": 800},
        "tls": {"host": receiver[2], "peer": receiver[1], "port": 8445},
    }
    peers = {"rakazo": source[2], "t3": "100.64.0.3"}
    rx = {
        "mcp": {"port": 8443, "peers": peers},
        "tls": {"bind": receiver[2], "peer": source[1], "port": 8445},
    }
    files = {
        "receiver": {"local.pem": receiver[0], "peer.pem": source[0]},
        "source": {"local.pem": source[0], "peer.pem": receiver[0]},
    }
    check_network("source", tx, files["source"])
    check_network("receiver", rx, files["receiver"])
    for role, cfg, field, patch in (
        ("source", tx, "feed", {"uid": 0}),
        ("source", tx, "feed", {"socket": "/tmp/other.sock"}),
        ("source", tx, "tls", {"host": peers["t3"]}),
        ("receiver", rx, "tls", {"bind": "0.0.0.0"}),
        ("receiver", rx, "tls", {"peer": "0" * 64}),
        ("receiver", rx, "tls", {"port": 8443}),
        ("receiver", rx, "mcp", {"port": 8445}),
        ("receiver", rx, "mcp", {"peers": peers | {"rakazo": peers["t3"]}}),
        ("receiver", rx, "mcp", {"peers": peers | {"t3": receiver[2]}}),
    ):
        try:
            check_network(role, cfg | {field: cfg[field] | patch}, files[role])
        except ValueError:
            continue
        raise AssertionError("accepted misbound address, port, source or certificate")
    print(
        "PASS launch requires pinned addresses and ports, correct feed socket and unprivileged origin"
    )


def test(root):
    def identity(role, addr, folder):
        folder.mkdir()
        data = prepare(folder, role, addr)
        return ((folder / "local.pem").read_bytes(), data["tlsDerSha256"], addr)

    source = identity("source", "100.64.0.1", root / "a")
    receiver = identity("receiver", "100.64.0.2", root / "b")
    network(source, receiver)
    other = identity("receiver", source[2], root / "c")
    public = (root / "a/observer.pub").read_bytes()
    pin = sha256(public).hexdigest()
    now = datetime.now(UTC)
    check_pair(source, receiver, public, pin, now)

    def refuse(a=source, b=receiver, pub=public, digest=pin, when=now):
        try:
            check_pair(a, b, pub, digest, when)
        except ValueError:
            return
        raise AssertionError("accepted an invalid pair")

    refuse(receiver, source)
    refuse(b=other)
    refuse(a=(source[0], receiver[1], source[2]))
    refuse(b=(*receiver[:2], "100.64.0.3"))
    refuse(a=(source[0] + receiver[0], *source[1:]))
    refuse(b=(receiver[0] + b"unexpected data", *receiver[1:]))
    der = ssl.PEM_cert_to_DER_cert(source[0].decode())
    damaged = der[:-1] + bytes([der[-1] ^ 1])
    refuse(
        a=(
            ssl.DER_cert_to_PEM_cert(damaged).encode(),
            sha256(damaged).hexdigest(),
            source[2],
        )
    )
    refuse(pub=public[:-1], digest=sha256(public[:-1]).hexdigest())
    refuse(digest="0" * 64)
    refuse(when=now + timedelta(days=181))
    refuse(when=now - timedelta(days=1))
    print("PASS public pair, role, address, encoding, pin and validity controls")


with TemporaryDirectory() as folder:
    test(Path(folder))
