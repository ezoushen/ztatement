"""Rotate real loopback mTLS certificates and exercise coordinator recovery."""

import asyncio
import base64
import os
import socket
import ssl
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
from ops import renew
from tests.runtime.direct_https_test import HOST, running
from tests.support.https import certificate
from tests.support.sources import fixture
from ztatement.runtime import rotation
from ztatement.runtime.delivery import send

check = TestCase()


async def exercise(tmp, claims=False):
    store, tls, feeds, _, signed = fixture(tmp)
    del store["sources"]["beta"]
    # The server still needs only the active collector's client certificate.
    tls["ca"] = feeds["alpha"]["cert"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    dirs = [tmp / n for n in ("current", "next", "foreign")]
    for d in dirs:
        d.mkdir()
    a, b, c = dirs
    certificate(a, dns=HOST)
    await asyncio.sleep(1.1)
    certificate(b, dns=HOST)
    certificate(c, dns="unrelated.invalid")
    old, new, foreign = [renew.leaf(d / "server.pem") for d in dirs]
    tls.update(delivery="https", port=port, rotationDirectory=str(tmp))
    cfg = {
        "role": "receiver",
        "store": store,
        "tls": tls,
        "mcp": {
            "hostname": HOST,
            "claimSources": ["alpha"] if claims else [],
            "port": port,
            "allGroups": True,
            "auth": {"test": "1" * 64},
            "peers": {"test": "127.0.0.1"},
            "sourceAccess": {"test": ["alpha"]},
            "toolAccess": {"test": ["verify_observation"]},
        },
    }

    def serve(d):
        tls.update(serverCert=str(d / "server.pem"), serverKey=str(d / "server.key"))
        return running(tmp, cfg)

    state = tmp / "state.json"
    feed = feeds["alpha"] | {
        "delivery": "https",
        "claimMcp": claims,
        "host": HOST,
        "port": port,
        "ca": str(a / "server.pem"),
        "peer": rotation.pin(old),
        "rotationState": str(state),
    }
    ack = tmp / ("ack-" + store["sources"]["alpha"]["peer"])
    issued = int(time.time())

    async def push():
        nonlocal issued
        issued += 1
        await send(feed, signed("alpha", issued=issued))

    async def offer(phase, cert=new):
        value = f"{phase}:{rotation.pin(old)}:{base64.b64encode(cert).decode()}:{os.urandom(16).hex()}".encode()
        rotation.atomic(tmp / "offer", value)
        await push()
        await push()
        assert ack.read_text() == rotation.pin(value)

    def pins():
        return rotation.load(feed, ssl.create_default_context())[1]

    async with serve(a):
        await offer("check", old)
        with check.assertRaises(ValueError):
            await offer("prepare", foreign)
        assert pins() == [rotation.pin(old)]
        await offer("prepare")
        assert len(pins()) == 2
        with check.assertRaises(ValueError):
            await offer("commit")
        await offer("cancel")
        assert pins() == [rotation.pin(old)]
    async with serve(b):
        with check.assertRaises(ssl.SSLError):
            await push()
    async with serve(a):
        await offer("prepare")
    async with serve(b):
        await offer("probe")
        await offer("commit")
        assert pins() == [rotation.pin(new)]
        await offer("commit")
    async with serve(a):
        with check.assertRaises((ValueError, ssl.SSLError)):
            await push()
    print(
        "PASS real mTLS prepare, wrong SAN, premature commit, cancel, switch, durable ack and retired leaf rejection"
    )


def recovery(tmp):
    current = tmp / "current"
    for failure in ("probe", "commit"):
        folder = tmp / "stage"
        folder.mkdir()
        for suffix in ("crt", "key"):
            (folder / ("new." + suffix)).write_bytes(
                (
                    tmp / "next" / ("server.pem" if suffix == "crt" else "server.key")
                ).read_bytes()
            )
        cert, key = current / "server.pem", current / "server.key"
        calls = []

        def announce(cfg, phase, *args, calls=calls, failure=failure):
            calls.append(phase)
            if phase == failure:
                raise TimeoutError

        def install(cfg, crt, k, version, calls=calls):
            calls.append(version)
            crt.write_bytes((renew.PENDING / (version + ".crt")).read_bytes())
            k.write_bytes((renew.PENDING / (version + ".key")).read_bytes())

        with (
            patch.object(renew, "announce", announce),
            patch.object(renew, "install", install),
            check.assertRaises(TimeoutError),
        ):
            renew.rotate({}, cert, key, folder)
        if failure == "probe":
            assert (
                calls == ["prepare", "new", "probe", "old", "cancel"]
                and not renew.PENDING.exists()
            )
        else:
            assert calls == ["prepare", "new", "probe", "commit"]
            with (
                patch.object(renew, "probe"),
                patch.object(renew, "announce") as confirm,
            ):
                renew.recover({}, cert, key)
                assert confirm.call_args.args[1] == "commit"
            assert not renew.PENDING.exists()
    print("PASS rollback before commit and forward recovery after interrupted commit")


if __name__ == "__main__":
    dns = socket.getaddrinfo

    def local(name, *args, **kwargs):
        assert name in (HOST, "127.0.0.1")
        return dns("127.0.0.1", *args, **kwargs)

    with (
        TemporaryDirectory() as directory,
        patch("socket.getaddrinfo", local),
        patch.dict(os.environ, STATE_DIRECTORY=directory),
    ):
        tmp = Path(directory)
        asyncio.run(exercise(tmp))
        with (
            TemporaryDirectory() as directory2,
            patch.dict(os.environ, STATE_DIRECTORY=directory2),
        ):
            asyncio.run(exercise(Path(directory2), True))
        with patch.multiple(
            renew, CONFIG=tmp, PENDING=tmp / "pending", OFFER=tmp / "offer"
        ):
            recovery(tmp)
