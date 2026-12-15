"""Test independent, unbound credentials and TLS using memory buffers."""

import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path[:0] = [
    str(Path(__file__).resolve().parent),
    str(Path(__file__).resolve().parent.parent),
]
from local_tls import check_local_tls, handshake
from provision import prepare

from source_relay import tls


def test(root):
    def trial(role, addr):
        folder = root / role
        folder.mkdir()
        result = prepare(folder, role, addr)
        assert result == json.loads((folder / "enrollment.json").read_bytes())
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in folder.iterdir())
        assert (
            not (folder / "binding.json").exists()
            and not (folder / "peer.pem").exists()
        )
        assert (folder / "observer.key").exists() == (role == "source")
        if role == "source":
            assert (
                hashlib.sha256((folder / "observer.pub").read_bytes()).hexdigest()
                == result["observerRawSha256"]
            )
        try:
            prepare(folder, role, addr)
        except FileExistsError:
            pass
        else:
            raise AssertionError("overwrote identity")
        return {
            "cert": str(folder / "local.pem"),
            "key": str(folder / "local.key"),
            "pin": result["tlsDerSha256"],
        }

    a = trial("source", "100.64.0.1")
    b = trial("receiver", "100.64.0.2")
    assert a["pin"] != b["pin"]
    check_local_tls(root / "source", "100.64.0.1", a["pin"])
    check_local_tls(root / "receiver", "100.64.0.2", b["pin"])
    client, server = handshake(
        tls(a | {"ca": b["cert"]}, False),
        tls(b | {"ca": a["cert"]}, True),
        "100.64.0.2",
    )
    for side, peer in ((client, b), (server, a)):
        assert side.version() == "TLSv1.3"
        assert hashlib.sha256(side.getpeercert(True)).hexdigest() == peer["pin"]
    print(
        "PASS isolated service identities, TLS 1.3 pair, public pins, no overwritten key, binding, or installed peer"
    )


with TemporaryDirectory() as d:
    test(Path(d))
