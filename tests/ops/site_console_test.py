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

# Card mode is explicit, standing only, and separate from the Space grant.
card = candidate | {
    "reader": "ztatement_card_reader",
    "purpose": "card-authorization",
    "expiresAt": console.UNTIL_REVOKED,
}
issued = console.review(card, ident, owner, standing=True, card=True)
assert (
    set(issued) == {"request", "expiresAt"} and issued["expiresAt"] == card["expiresAt"]
)
assert issued["request"] not in (preview["request"], accepted["request"])
for value, options in (
    (card, {}),  # card purpose with the group reviewer
    (standing, {"card": True}),  # group purpose with the card reviewer
    (card | {"reader": "ztatement_reader"}, {"card": True}),
    (standing | {"reader": "ztatement_card_reader"}, {}),
    (card | {"purpose": "group-observation"}, {"card": True}),
    (card | {"expiresAt": now + 3600}, {"card": True}),
    (card | {"subject": "other"}, {"card": True}),
):
    with test.assertRaises(AssertionError):
        console.review(value, ident, owner, standing=True, **options)
with test.assertRaises(AssertionError):  # no timed card grant
    console.review(card | {"expiresAt": now + 3600}, ident, owner, card=True)
with test.assertRaises(AssertionError):
    console.review(card, ident, owner, standing=True, card=1)
assert console.scope(True) == ("card-authorization", "ztatement_card_reader")
assert console.scope(False) == ("group-observation", "ztatement_reader")
source = here / "ops" / "site_card_job.mjs"
assert console.CARD_PROGRAM == console.digest(source.read_text())
assert console.CARD_PROGRAM != console.PROGRAM

with (
    TemporaryDirectory() as tmp,
    patch.object(console, "Path", lambda _: Path(tmp).resolve()),
    patch.object(
        console, "private", lambda path: path.mkdir(mode=0o700, exist_ok=True)
    ),
):
    for options in ({}, {"standing": True}, {"card": True}):
        with test.assertRaises(AssertionError):
            console.retain(card, "fixture", issued["request"], **options)
    with test.assertRaises(AssertionError):  # a group grant is not a card grant
        console.retain(standing, "fixture", issued["request"], standing=True, card=True)
    with test.assertRaises(AssertionError):  # a card grant is not a group grant
        console.retain(card, "fixture", issued["request"], standing=True)
    console.retain(card, "fixture", issued["request"], standing=True, card=True)
    saved = Path(tmp) / "card" / "approved"
    assert saved.stat().st_mode & 0o777 == 0o600 and saved.stat().st_nlink == 1
    assert json.loads(saved.read_bytes()) == {
        "grant": card,
        "readerKey": "fixture",
        "request": issued["request"],
    }
    assert not (Path(tmp) / "standing").exists()
    with test.assertRaises(FileExistsError):
        console.retain(card, "fixture", issued["request"], standing=True, card=True)
    console.retain(standing, "fixture", accepted["request"], standing=True)
    assert (Path(tmp) / "standing" / "approved").is_file()


def run(body):
    # site_paths is the first host check. Reaching it means the body was accepted.
    with patch.object(console, "site_paths", side_effect=RuntimeError):
        console.operate(body)


base = {"owner": owner, "receipt": ident, "mode": "review", "program": ""}
for body in (
    {"card": True},
    {"card": True, "standing": False},
    {"card": True, "standing": True, "direct": True},
    {"card": 1, "standing": True},
    {"card": "yes", "standing": True},
):
    with test.assertRaises(AssertionError):
        run(base | body)
for body in ({}, {"standing": True}, {"card": True, "standing": True}):
    with test.assertRaises(RuntimeError):
        run(base | body)
with (
    patch.object(console, "site_paths", return_value=("pg", Path("rel"), Path("env"))),
    patch.object(console.tempfile, "TemporaryDirectory", side_effect=RuntimeError),
):
    program = source.read_text()
    group = {"standing": True, "program": program}
    with test.assertRaises(AssertionError):  # each mode has its own program digest
        console.operate(base | group | {"card": True, "program": ""})
    with test.assertRaises(AssertionError):
        console.operate(base | group)
    with test.assertRaises(RuntimeError):  # the card program passes in card mode
        console.operate(base | group | {"card": True})
print(
    "PASS card mode: own purpose and reader, standing only, no direct, own program digest and approval slot"
)
