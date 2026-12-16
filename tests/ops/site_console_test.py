"""Isolated checks only. No connection, prompts, credentials or approvals."""

import json
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

here = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(here))
from ops import site_console as console

test = TestCase()
now = int(time.time())
ident = {
    "client": "fixture_01",
    "redirect": "http://127.0.0.1:53740/callback",
    "completed": now,
    "start": now - 1,
}
candidate = {
    "client": ident["client"],
    "space": console.SPACE,
    "subject": "sample",
    "audience": console.AUDIENCE,
    "reader": "ztatement_reader",
    "validFrom": now,
    "expiresAt": now + 3600,
    "purpose": "group-observation",
    "envelope": "f" * 64,
}
owner = console.digest("sample")
preview = console.review(candidate, ident, owner)
assert set(preview) == {"request", "expiresAt"}
assert console.review(candidate | {"envelope": "0" * 64}, ident, owner) != preview
for changed in (
    {"subject": "other"},
    {"expiresAt": now + 3601},
    {"space": "other"},
    {"audience": "other"},
    {"client": "other"},
    {"purpose": "other"},
):
    with test.assertRaises(AssertionError):
        console.review(candidate | changed, ident, owner)
with patch.object(console.sp, "run") as execute:
    for changed in (
        {"client": "fixture';"},
        {"redirect": "http://other.invalid/"},
        {"completed": now - 301, "start": now - 302},
    ):
        with test.assertRaises(AssertionError):
            console.validated(ident | changed)
    with test.assertRaises(AssertionError):
        console.query("test", console.MEMBER, {"sql": "SELECT 1"}, ident)
    execute.assert_not_called()
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    for slot in (None, root / "decision"):
        console.job(root, root / "release", root / "console.mjs", root / "unused", slot)
        spec = json.loads((root / "job.json").read_text())["services"]["issuer"]
        assert (
            spec["network_mode"] == "none"
            and spec["read_only"]
            and spec["user"] == "65534:65534"
        )
        assert spec["cap_drop"] == ["ALL"] and spec["logging"] == {"driver": "none"}
        if slot is None:
            assert "environment" not in spec and all(
                m.endswith(":ro") for m in spec["volumes"]
            )
        else:
            assert set(spec["environment"]) == {
                "ENCRYPTION_KEY",
                "ENCRYPTION_MASTER_KEYS",
                "MASTER_KEY_PROVIDER",
            }
            assert [m for m in spec["volumes"] if m.endswith(":rw")] == [
                f"{slot}:/decision:rw"
            ]
print(
    "PASS one-hour review, exact identity and purpose, changed envelope, expired callback, unapproved SQL and provider isolation"
)

standing = candidate | {"expiresAt": console.UNTIL_REVOKED}
with test.assertRaises(AssertionError):
    console.review(candidate, ident, owner, standing=True)
with test.assertRaises(AssertionError):
    console.review(standing, ident, owner)
accepted = console.review(standing, ident, owner, standing=True)
assert accepted["request"] != preview["request"]
with (
    TemporaryDirectory() as tmp,
    patch.object(console, "Path", lambda _: Path(tmp).resolve()),
    patch.object(
        console, "private", lambda path: path.mkdir(mode=0o700, exist_ok=True)
    ),
):
    with test.assertRaises(AssertionError):
        console.retain(candidate, "fixture", preview["request"], standing=True)
    console.retain(standing, "fixture", accepted["request"], standing=True)
    saved = Path(tmp) / "standing" / "approved"
    assert saved.stat().st_mode & 0o777 == 0o600 and saved.stat().st_nlink == 1
    assert json.loads(saved.read_bytes())["grant"] == standing
    with test.assertRaises(FileExistsError):
        console.retain(standing, "fixture", accepted["request"], standing=True)
print(
    "PASS independent standing consent, one-hour substitution refused in both directions and no overwrite"
)
