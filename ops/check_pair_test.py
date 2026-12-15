"""Negative and positive controls for independent public identity checks."""

import ssl
import sys
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_pair import check_pair
from provision import prepare


def test(root):
    def identity(role, addr, folder):
        folder.mkdir()
        data = prepare(folder, role, addr)
        return ((folder / "local.pem").read_bytes(), data["tlsDerSha256"], addr)

    source = identity("source", "100.64.0.1", root / "a")
    receiver = identity("receiver", "100.64.0.2", root / "b")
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
