"""Exercise owner-only credential loading without using any live credential."""

import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parent))
from t3_acceptance import authorization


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


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory() as directory:
        test(Path(directory))
