"""Exercise owner-only credential loading without using any live credential."""

import json
import os
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ops.clients.t3_acceptance import authorization
from ops.clients.t3_live_pair import inputs


def test(base):
    path = base / "acceptance.json"
    record = {"at": 1000, "until": 4600, "token": "a" * 64}

    def refused(now=1000):
        try:
            authorization(base, now)
        except (ValueError, OSError):
            return
        raise AssertionError("unexpected authorization")

    refused()
    path.write_text(json.dumps(record))
    assert authorization(base, 1000) == "Bearer " + record["token"]
    assert authorization(base, 4499) == "Bearer " + record["token"]
    check = TestCase()
    other_file = base / "standing.json"
    with check.assertRaises(FileNotFoundError):
        authorization(base, 1000, standing=True)
    other_file.write_text(json.dumps(record))
    with check.assertRaises(ValueError):
        authorization(base, 1000, standing=True)
    other_file.write_text(json.dumps({"approval": "c" * 64, "token": "b" * 64}))
    assert authorization(base, 5000, standing=True) == "Bearer " + "b" * 64
    other_file.chmod(0o644)
    with check.assertRaises(ValueError):
        authorization(base, 5000, standing=True)
    other_file.unlink()
    refused(999)
    refused(4500)
    refused(4600)
    base.chmod(0o750)
    refused()
    base.chmod(0o700)
    path.chmod(0o640)
    refused()
    path.chmod(0o600)
    other = base / "other"
    other.hardlink_to(path)
    refused()
    path.unlink()
    path.symlink_to(other)
    refused()
    path.unlink()
    for invalid in ({"until": 4601}, {"token": "f" * 63}, {"at": True}):
        path.write_text(json.dumps(record | invalid))
        refused()
    print(
        "PASS client grant window, duration, permissions, hard links, symlinks and malformed credentials"
    )


def test_launcher(home):
    folder = home / "Library/Application Support/Ztatement/space-v1"
    folder.mkdir(parents=True)
    script = folder / "t3_standing.py"
    launcher = Path(__file__).resolve().parents[2] / "ops/clients/t3_acceptance.py"
    script.write_bytes(launcher.read_bytes())
    args = ["-IB", str(script), "--standing"]
    server = {
        "enabled": True,
        "command": "/Library/Ztatement/acceptance/.venv/bin/python",
        "args": args,
    }
    texts = ["first", "reply"]
    pair = [
        {
            "messageId": text,
            "replyTo": "" if text == "first" else "first",
            "textSha256": sha256(text.encode()).hexdigest(),
        }
        for text in texts
    ]
    with patch.object(Path, "home", return_value=home):
        assert inputs(server, texts, pair).args == args
        fresh = {
            "messageId": "new",
            "replyTo": "",
            "textSha256": sha256(b"new").hexdigest(),
        }
        three = texts + ["new"]
        assert inputs(server, three, [*pair, fresh], 1000).args == args
        with TestCase().assertRaises(AssertionError):
            inputs(server, three, [*pair, fresh])
        for change in (
            {"messageId": pair[0]["messageId"]},
            {"replyTo": pair[0]["messageId"]},
            {"textSha256": pair[1]["textSha256"]},
        ):
            with TestCase().assertRaises(AssertionError):
                inputs(server, three, [*pair, fresh | change], 1000)
        for change in (
            {"args": args[:2]},
            {"enabled": False},
            {"env": {"EXTRA": "value"}},
        ):
            with TestCase().assertRaises(AssertionError):
                inputs(server | change, texts, pair)
        script.write_text("changed")
        with TestCase().assertRaises(AssertionError):
            inputs(server, texts, pair)
    print(
        "PASS standing pair verifier pins the client command and refuses unapproved arguments or modified launcher"
    )


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory() as directory:
        test(Path(directory))
        test_launcher(Path(directory).resolve())
