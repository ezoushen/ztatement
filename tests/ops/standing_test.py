"""No real grant, host accounts, credentials or network access."""

import json
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ops import site_console as console
from ops import standing_origin as origin
from ops.standing_units import INGRESS, ORIGIN, WATCHER, units

test = TestCase()
grant = {
    "space": origin.SPACE,
    "subject": "fixture",
    "audience": origin.AUDIENCE,
    "reader": "ztatement_reader",
    "purpose": "group-observation",
    "validFrom": 10,
    "expiresAt": origin.UNTIL_REVOKED,
}
config = {
    "approval": "b" * 64,
    "store": {
        "space": origin.SPACE,
        "subject": "fixture",
        "audience": origin.AUDIENCE,
        "activatedAt": 10,
    },
}
data = {"request": config["approval"], "readerKey": "c" * 64, "grant": grant}
assert origin.authorize(config, data, 11) == grant
for k, v in {
    "space": "other",
    "subject": "other",
    "audience": "other",
    "reader": "other",
    "purpose": "other",
    "validFrom": 9,
    "expiresAt": 3610,
}.items():
    with test.assertRaises(AssertionError):
        origin.authorize(config, data | {"grant": grant | {k: v}}, 11)
card = grant | {"reader": "ztatement_card_reader", "purpose": "card-authorization"}
for change in ({"reader": card["reader"]}, {"purpose": card["purpose"]}, card):
    with test.assertRaises(
        AssertionError
    ):  # a card grant never starts the Space origin
        origin.authorize(config, data | {"grant": grant | change}, 11)
for change in ({"request": "a" * 64}, {"readerKey": ""}):
    with test.assertRaises(AssertionError):
        origin.authorize(config, data | change, 11)
with test.assertRaises(AssertionError):
    origin.authorize(config, data, 9)
with (
    TemporaryDirectory() as tmp,
    patch.object(origin, "AUTH", Path(tmp) / "auth"),
    patch.object(origin, "FEED", Path(tmp) / "feed"),
    patch.object(origin, "checked", return_value=""),
    patch.object(origin, "container", return_value="db"),
    patch.object(origin, "sql", return_value="foreign") as sql,
):
    with test.assertRaises(AssertionError):
        origin.cleanup("fixture")
    assert sql.call_count == 1 and sql.call_args.args[1].startswith("SELECT")
    sql.return_value = "fixture"
    origin.cleanup("fixture")
    assert (
        "NOLOGIN" in sql.call_args_list[-2].args[1]
        and "DROP ROLE" in sql.call_args.args[1]
    )
for role, leader, dependent in [
    ("source", ORIGIN, WATCHER),
    ("receiver", WATCHER, INGRESS),
]:
    unit = units(role, "a" * 40)
    key = WATCHER + ".d/standing.conf"
    assert ("Upholds=" + dependent) in unit[key if leader == WATCHER else leader]
    assert ("BindsTo=" + leader) in unit[key if dependent == WATCHER else dependent]
print(
    "PASS standing scope, expiry, owner, mismatched review, reader ownership and paired service lifecycle"
)
renamed = units(
    "receiver", "a" * 40, guard={"unit": "host-guard", "table": "inet host_guard"}
)
assert "Requires=host-guard.service" in renamed[WATCHER + ".d/standing.conf"]
assert f"BindsTo={WATCHER} host-guard.service" in renamed[INGRESS]
assert not any("receiver-guard" in text for text in renamed.values())
default = units(
    "receiver",
    "a" * 40,
    guard={"unit": "receiver-guard", "table": "inet receiver_guard"},
)
assert "Requires=receiver-guard.service" in default[WATCHER + ".d/standing.conf"]
for bad in (
    {"unit": "host-guard\nExecStartPre=/bin/sh", "table": "inet host_guard"},
    {"unit": "host-guard.service", "table": "inet host_guard"},
    {"unit": "host-guard"},
):
    try:
        units("receiver", "a" * 40, guard=bad)
    except ValueError:
        continue
    raise AssertionError(bad)
print(
    "PASS the receiver's standing units name the host's checked guard unit; the default is unchanged"
)

# The site's supplemental decision must refer to the current group grant.

now = int(time.time())
receipt = {
    "client": "client_1234",
    "start": now - 1,
    "completed": now,
    "redirect": "http://127.0.0.1:5678/callback",
}
original = grant | {"envelope": "0" * 64, "wrappedKey": "fixture"}
value = {k: v for k, v in original.items() if k != "wrappedKey"}
value.update(client=receipt["client"], validFrom=now)
base = console.review(value, receipt, console.digest("fixture"), standing=True)
parent = config["approval"]
preview = console.direct_review(base, parent)
assert preview["request"] != base["request"]
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "standing").mkdir()
    assert console.approve_direct(root, value, parent, preview, receipt) == preview | {
        "issued": True
    }
    path = root / "standing" / "direct"
    record = json.loads(path.read_text())
    assert origin.direct_start(record, parent, original, now + 2) == record["validFrom"]
    for change in (
        {"parent": "e" * 64},
        {"purpose": "group-observation"},
        {"request": base["request"]},
        {"validFrom": now},
        {"review": value | {"subject": "other"}},
        {"review": value | {"envelope": "b" * 64}},
    ):
        with test.assertRaises(AssertionError):
            origin.direct_start(record | change, parent, original, now + 2)
    with test.assertRaises(FileExistsError):
        console.approve_direct(root, value, parent, preview, receipt)
    with test.assertRaises(AssertionError):
        origin.authorize(config, data | {"grant": grant | {"directFrom": 11}}, 12)
print(
    "PASS direct scope explicitly linked to standing grant, account, envelope and new approval; replay rejected"
)
