"""No real grant, host accounts, credentials or network access."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import standing_origin as origin
from standing_units import INGRESS, ORIGIN, WATCHER, units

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
