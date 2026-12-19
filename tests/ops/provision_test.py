"""Test independent, unbound credentials and TLS using memory buffers."""

import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ops.local_tls import check_local_tls, handshake
from ops.provision import GUARD_NAMES, place, prepare, vacant
from ops.provision import guard_names as checked_names
from ztatement.source.source_relay import tls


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


def guard_names(root):
    """Provisioning keeps a receiver guard's names file and still refuses an existing deployment."""
    kept = json.dumps({"unit": "host-guard", "table": "inet host_guard"}).encode()

    def candidate(name):
        folder = root / name / "candidate"
        folder.mkdir(parents=True)
        (folder / "local.key").write_bytes(b"key")
        return folder

    def config(name, files):
        folder = root / name / "config"
        folder.mkdir(parents=True)
        for file, data in files.items():
            (folder / file).write_bytes(data)
        return folder

    def refused(enrolled, target, kept):
        before = sorted(p.name for p in target.iterdir()) if target.is_dir() else None
        try:
            place(enrolled, target, kept)
        except FileExistsError:
            assert (enrolled / "local.key").exists() and not (
                enrolled / GUARD_NAMES
            ).exists()
            if before is not None:
                assert sorted(p.name for p in target.iterdir()) == before
            return True
        return False

    # No names file: the config directory must be absent, as before.
    enrolled, target = candidate("plain"), root / "plain" / "config"
    assert vacant(target, None)
    place(enrolled, target, None)
    assert [p.name for p in target.iterdir()] == ["local.key"] and not enrolled.exists()
    assert refused(candidate("plain-taken"), config("plain-taken", {}), None)
    # The names file alone: the install keeps it, next to the new identity.
    enrolled, target = candidate("named"), config("named", {GUARD_NAMES: kept})
    assert vacant(target, kept)
    place(enrolled, target, kept)
    assert sorted(p.name for p in target.iterdir()) == sorted(
        [GUARD_NAMES, "local.key"]
    )
    assert (target / GUARD_NAMES).read_bytes() == kept
    assert sorted(p.name for p in (root / "named").iterdir()) == ["config"]
    # Anything more, a changed file or a link is an existing deployment or a swap: refused.
    assert refused(
        candidate("deployed"),
        config("deployed", {GUARD_NAMES: kept, "binding.json": b"{}"}),
        kept,
    )
    assert refused(candidate("changed"), config("changed", {GUARD_NAMES: b"{}"}), kept)
    linked = config("linked", {})
    (linked / GUARD_NAMES).symlink_to(
        config("linked-target", {GUARD_NAMES: kept}) / GUARD_NAMES
    )
    assert refused(candidate("linked"), linked, kept)
    alias = root / "alias" / "config"
    alias.parent.mkdir()
    alias.symlink_to(config("alias-target", {GUARD_NAMES: kept}))
    assert refused(candidate("alias"), alias, kept)
    assert refused(candidate("absent"), root / "absent" / "config", kept)
    print(
        "PASS provisioning keeps the receiver guard's names file and refuses any other existing config"
    )


def read_once(root):
    """The names file is read once: the unit checked is the file's, and the bytes kept are the bytes
    checked, even if the file changes while systemctl runs."""
    first = {"unit": "host-guard", "table": "inet host_guard"}
    kept = json.dumps(first).encode()
    config = root / "config"
    config.mkdir()
    path = config / GUARD_NAMES
    path.write_bytes(kept)
    checked = []

    def command(*args):
        checked.append(args)
        path.write_text(
            json.dumps({"unit": "other-guard", "table": "inet other_guard"})
        )

    assert checked_names(command, path) == kept
    assert checked == [("systemctl", "is-active", "--quiet", "host-guard")]
    assert not vacant(config, kept)
    checked.clear()
    path.unlink()
    assert checked_names(lambda *args: checked.append(args), path) is None
    assert checked == [("systemctl", "is-active", "--quiet", "receiver-guard")]
    print(
        "PASS provisioning reads the guard names file once: the unit checked and the bytes kept agree, "
        "and a later change is refused"
    )


with TemporaryDirectory() as d:
    test(Path(d))
with TemporaryDirectory() as d:
    read_once(Path(d))
with TemporaryDirectory() as d:
    guard_names(Path(d))
