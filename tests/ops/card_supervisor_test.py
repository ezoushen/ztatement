"""No real grant, host accounts, credentials, Docker or database: subprocesses and ownership are mocked."""

import json
import os
import re
import socket
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
from ops import card_supervisor as card
from ops import stage
from ops import standing_origin as space

test = TestCase()
KEY = "c" * 64
REQUEST = "b" * 64
MARKER = "ztatement-card-" + REQUEST
bound = {
    "space": card.SPACE,
    "group": None,
    "thread": "thread",
    "subject": "fixture",
    "bot": "bot_1",
}
grant = {
    "space": card.SPACE,
    "subject": "fixture",
    "audience": card.AUDIENCE,
    "reader": "ztatement_card_reader",
    "purpose": "card-authorization",
    "validFrom": 10,
    "expiresAt": card.UNTIL_REVOKED,
}
data = {"request": REQUEST, "readerKey": KEY, "grant": grant}
# Anything of the Space origin: its login, container, directories and approval.
SPACE_NAMES = [
    r"(?<![\w-])ztatement_reader(?![\w-])",
    re.escape(space.NAME),
    re.escape(str(space.AUTH)) + r"(?![\w-])",
    re.escape(str(space.FEED)) + r"(?![\w-])",
    re.escape(str(space.APPROVED.parent)),
    r"ops/origin\.mjs",
]


def names_space(text):
    return any(re.search(pattern, text) for pattern in SPACE_NAMES)


# The grant: card purpose and reader only, standing, bound to the source's scope, never a direct start.
assert card.authorize(bound, data, 11) == grant
space_grant = grant | {"reader": "ztatement_reader", "purpose": "group-observation"}
for label, change in {
    "space": {"space": "other"},
    "subject": {"subject": "other"},
    "audience": {"audience": "other"},
    "the Space login": {"reader": "ztatement_reader"},
    "another login": {"reader": "other"},
    "the Space purpose": {"purpose": "group-observation"},
    "a direct start": {"directFrom": 11},
    "not yet valid": {"validFrom": 12},
    "no start": {"validFrom": 0},
    "expiring": {"expiresAt": 3610},
}.items():
    with test.assertRaises(AssertionError, msg=label):
        card.authorize(bound, data | {"grant": grant | change}, 11)
with test.assertRaises(AssertionError):
    card.authorize(bound, data | {"grant": space_grant}, 11)
for change in (
    {"request": "a" * 63},
    {"readerKey": ""},
    {"readerKey": "C" * 64},
):
    with test.assertRaises(AssertionError):
        card.authorize(bound, data | change, 11)
for change in ({"subject": "other"}, {"space": "other"}):
    with test.assertRaises(AssertionError):
        card.authorize(bound | change, data, 11)
print(
    "PASS card grant: its own purpose and login, standing, the source's scope; no direct start"
)

# The paths the origin entry point, the units, staging and the supervisor agree on.
entry = (root / "ops/card_origin.mjs").read_text()
unit = (root / "ops/ztatement-card-origin.service").read_text()
assert str(card.SOCKET) == stage.PROVIDER and str(card.SOCKET) in entry
for path, name in ((card.AUTH, "grant.json"), (card.AUTH, "binding.json")):
    assert f'"{path}"' in entry and f'+ "/{name}"' in entry
assert f'"{card.READER}"' in entry
for path in (card.APPROVED, card.SOURCE):
    assert "ConditionPathExists=" + str(path) in unit
assert card.UID not in (space.UID, space.GID) and card.GID not in (space.UID, space.GID)
assert card.NAME != space.NAME and card.AUTH != space.AUTH and card.FEED != space.FEED
assert not card.APPROVED.is_relative_to(space.APPROVED.parent)
source = (root / "ops/card_supervisor.py").read_text()
assert not names_space(source) and "ztatement_card_reader" in source
print("PASS card supervisor, origin entry, unit and staging use the same card paths")


def fixture(tmp):
    return (
        patch.object(card, "AUTH", Path(tmp) / "auth"),
        patch.object(card, "FEED", Path(tmp) / "feed"),
        patch.object(card, "SOCKET", Path(tmp) / "feed/provider.sock"),
    )


def seed(tmp, marker=MARKER):
    (Path(tmp) / "auth").mkdir()
    (Path(tmp) / "auth/approval").write_text(marker)
    (Path(tmp) / "auth/grant.json").write_text("{}")
    (Path(tmp) / "auth/binding.json").write_text("{}")
    (Path(tmp) / "feed").mkdir()


# Cleanup is limited to what carries this approval's marker.
with TemporaryDirectory() as tmp:
    a, f, s = fixture(tmp)
    with (
        a,
        f,
        s,
        patch.object(card, "checked", return_value="") as checked,
        patch.object(card, "container", return_value="db"),
        patch.object(card, "sql", return_value="foreign") as sql,
    ):
        assert card.tagged() is None and card.cleanup(None) is None
        sql.assert_not_called()
        seed(tmp, "ztatement-card-" + "a" * 64)
        assert card.tagged() == "ztatement-card-" + "a" * 64
        with test.assertRaises(AssertionError):  # another approval's marker
            card.cleanup(MARKER)
        checked.assert_not_called()
        sql.assert_not_called()
        assert (Path(tmp) / "auth/grant.json").exists()
        (Path(tmp) / "auth/approval").write_text(MARKER)
        with test.assertRaises(AssertionError):  # a login that is not ours
            card.cleanup(MARKER)
        assert sql.call_count == 1 and sql.call_args.args[1].startswith("SELECT")
        assert (Path(tmp) / "auth/approval").exists()  # the tag outlives a refused drop
        sql.return_value = MARKER
        card.cleanup(MARKER)
        assert "NOLOGIN" in sql.call_args_list[-2].args[1]
        assert "DROP ROLE ztatement_card_reader" in sql.call_args.args[1]
        assert not (Path(tmp) / "auth").exists() and not (Path(tmp) / "feed").exists()
        seen = [str(c) for c in checked.call_args_list + sql.call_args_list]
        assert not any(names_space(text) for text in seen)
        assert any("name=^/" + card.NAME + "$" in text for text in seen)
        assert any("org.ztatement.scope=" + MARKER in text for text in seen)
    with a, f, s:
        (Path(tmp) / "feed").mkdir()  # a directory without its tag is not ours
        with test.assertRaises(AssertionError):
            card.tagged()
print(
    "PASS card cleanup refuses another approval's tag or login and drops only its own"
)

# The provider's directory and socket go to the source's group, in that order.
with TemporaryDirectory(dir="/tmp") as tmp:
    a, f, s = fixture(tmp)
    chown, gid = [], type("Group", (), {"gr_gid": 4242})
    with (
        a,
        f,
        s,
        patch.object(card, "UID", os.getuid()),
        patch.object(card.grp, "getgrnam", return_value=gid) as lookup,
        patch.object(card.os, "chown", lambda *a, **k: chown.append((a, k))),
    ):
        card.FEED.mkdir()
        os.chmod(card.FEED, 0o700)
        with test.assertRaises(FileNotFoundError):
            card.publish()
        with test.assertRaises(AssertionError):  # a file, or a link, is no socket
            card.SOCKET.write_text("x")
            card.publish()
        card.SOCKET.unlink()
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(card.SOCKET))
            chown.clear()
            card.publish()
        lookup.assert_called_with("ztatement-card-source")
        assert chown == [
            ((card.FEED, 0, 4242), {}),
            ((card.SOCKET, 0, 4242), {"follow_symlinks": False}),
        ]
        assert card.FEED.stat().st_mode & 0o777 == 0o750
        assert card.SOCKET.stat().st_mode & 0o777 == 0o660
print(
    "PASS card provider directory and socket: root, the source's group, no access for others"
)


# One start: its own login, container and files; the login and key reach the provider on stdin only.
class Child:
    def __init__(self):
        self.wrote, self.closed = [], False
        child = self
        self.stdin = type(
            "In",
            (),
            {
                "write": lambda _, b: child.wrote.append(b),
                "close": lambda _: setattr(child, "closed", True),
            },
        )()
        self.stdout = type("Out", (), {"readline": lambda _: b"ready\n"})()

    def poll(self):
        return 1


def answer(*command):
    if command[:2] == ("docker", "inspect") and "Networks" in command[3]:
        return json.dumps({"rakazo": {"IPAddress": "172.20.0.2"}})
    if command[:3] == ("docker", "network", "inspect"):
        return "bridge"
    return ""


def start(tmp, approved, log=None):
    log = {"checked": [], "sql": [], "popen": []} if log is None else log
    files = {}
    child = Child()

    def sql(pg, query):
        log["sql"].append(query)
        return "rakazo" if "current_database" in query else ""

    def popen(command, **kwargs):
        log["popen"].append((command, kwargs))
        for name in ("grant.json", "binding.json"):
            files[name] = json.loads((card.AUTH / name).read_text())
        assert (card.AUTH / "approval").read_text() == MARKER
        return child

    a, f, s = fixture(tmp)
    card_dirs = (Path(tmp) / "auth", Path(tmp) / "feed")
    with (
        a,
        f,
        s,
        patch.object(card, "load", return_value=approved),
        patch.object(
            card, "checked", lambda *c: log["checked"].append(c) or answer(*c)
        ),
        patch.object(card, "container", lambda service, image: service),
        patch.object(card, "sql", sql),
        patch.object(card.sp, "run", return_value=type("R", (), {"returncode": 2})()),
        patch.object(card.sp, "Popen", popen),
        patch.object(card.select, "select", return_value=([child.stdout], [], [])),
        patch.object(card.os, "chown"),
        patch.object(Path, "is_socket", lambda self: True),
        patch.object(card, "publish", lambda: log.setdefault("published", True)),
        patch.object(card, "notify", lambda: log.setdefault("notified", True)),
    ):
        try:
            card.serve(bound)
        except RuntimeError as error:
            assert str(error) == "origin stopped"
        else:
            raise AssertionError("serve returned")
    log["dirs"] = card_dirs
    return log, files, child


with TemporaryDirectory() as tmp:
    log, files, child = start(tmp, data)
    assert log["published"] and log["notified"]
    ((cmd, kwargs),) = log["popen"]
    assert kwargs["stdin"] == card.sp.PIPE and "env" not in kwargs
    assert child.closed
    (written,) = child.wrote
    auth, feed = log["dirs"]
    sent = json.loads(written)
    assert set(sent) == {"reader", "key"} and sent["key"] == KEY
    url = sent["reader"]
    match = re.fullmatch(
        r"postgres://ztatement_card_reader:([0-9a-f]{64})@172\.20\.0\.2:5432/rakazo",
        url,
    )
    assert match
    # Nothing but stdin carries the login or the key.
    everything = json.dumps([cmd, log["checked"], log["sql"], files])
    assert match[1] not in everything and KEY not in everything
    assert files == {"grant.json": grant, "binding.json": {"bot": "bot_1"}}
    assert cmd[-1] == "/release/ops/card_origin.mjs" and "--entrypoint=node" in cmd
    assert cmd[cmd.index("--name") + 1] == card.NAME
    assert (
        "org.ztatement.scope=" + MARKER in cmd
        and f"--user={card.UID}:{card.GID}" in cmd
    )
    assert f"type=bind,src={auth},dst={auth},readonly" in cmd
    assert f"type=bind,src={feed},dst={feed}" in cmd
    create = next(q for q in log["sql"] if "CREATE ROLE" in q)
    assert "CREATE ROLE ztatement_card_reader LOGIN" in create
    assert f"COMMENT ON ROLE ztatement_card_reader IS '{MARKER}'" in create
    assert "GRANT SELECT ON " + card.TABLES + " TO ztatement_card_reader" in create
    assert (
        'GRANT SELECT ("id","spaceId","threadId","botId","userId") ON runs TO ztatement_card_reader;'
        in create
    )
    # No command, query or file names the Space origin.
    text = json.dumps([cmd, log["checked"], log["sql"], files])
    assert not names_space(text), text
print(
    "PASS card start: own login, container and marker; the login and key only on stdin"
)

# A grant that is not the card's never reaches the database or a container.
for bad in (
    data | {"grant": space_grant},
    data | {"grant": grant | {"directFrom": 11}},
):
    log = {"checked": [], "sql": [], "popen": []}
    with TemporaryDirectory() as tmp:
        with test.assertRaises(AssertionError):
            start(tmp, bad, log)
        assert not any(log.values()) and not any(Path(tmp).iterdir())
print("PASS card start refuses a Space grant and a direct start before any change")
