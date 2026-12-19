"""Install a dormant private service node on the receiver, without registering it."""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def get(*args):
    return subprocess.check_output(args, text=True, timeout=12).strip()


def render(template, revision, guard):
    """The edge unit for this release, ordered after and requiring the host's guard unit.

    guard: the receiver guard's names (receiver_guard.names()), checked again here.
    """
    try:
        from receiver_guard import check
    except ImportError:  # imported as ops.<module>
        from ops.receiver_guard import check

    unit = check(guard)["unit"]
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("revision")
    if template.count("@REVISION@") != 1 or template.count("@GUARD@") != 2:
        raise ValueError("edge unit template")
    return template.replace("@REVISION@", revision).replace("@GUARD@", unit)


def stage(revision, binary, template, expected, network):
    assert not sys.flags.optimize and os.geteuid() == 0
    assert (
        get("hostname", "-s")
        == json.loads(Path(__file__).with_name("site.json").read_bytes())[
            "receiverHost"
        ]
        and os.uname().machine == "x86_64"
    )
    try:
        from receiver_guard import names
    except ImportError:  # imported as ops.<module>
        from ops.receiver_guard import names

    guard = names()
    rendered = render(template, revision, guard)
    assert hashlib.sha256(binary).hexdigest() == expected
    assert get("tailscale", "get", "shields-up") == "true"
    assert get("systemctl", "is-active", guard["unit"]) == "active"
    assert not os.path.lexists("/etc/ztatement-space/binding.json")
    node = json.loads(get("tailscale", "status", "--json", "--peers=false"))
    tailnet = node["CurrentTailnet"]["StableID"]
    assert (
        node["Self"]["Online"]
        and hashlib.sha256(tailnet.encode()).hexdigest() == network
    )

    root = Path("/opt/ztatement/edge-v1")
    release = root / revision
    config = Path("/etc/ztatement-edge")
    unit = Path("/etc/systemd/system/ztatement-edge@.service")
    for path in (
        unit,
        config,
        release,
        "/var/lib/ztatement-edge",
        "/run/ztatement-edge",
    ):
        assert not os.path.lexists(path)
    for path in (root.parent, config.parent, unit.parent):
        assert path.resolve() == path and path.stat().st_uid == 0
        assert not path.stat().st_mode & 0o022
    os.umask(0o022)
    root.mkdir(exist_ok=True)
    assert (
        root.resolve() == root
        and root.stat().st_uid == 0
        and not root.stat().st_mode & 0o022
    )
    release.mkdir()
    config.mkdir()

    def put(path, content, mode):
        with path.open("xb") as f:
            f.write(content)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        assert path.read_bytes() == content

    put(release / "edge", binary, 0o555)
    put(config / "node.json", json.dumps({"Tailnet": tailnet}).encode(), 0o644)
    put(unit, rendered.encode(), 0o644)
    get("systemctl", "daemon-reload")
    for action in ("check", "enroll", "serve"):
        name = f"ztatement-edge@{action}.service"

        def prop(field, name=name):
            return get("systemctl", "show", name, "--property", field, "--value")

        assert prop("FragmentPath") == str(unit) and not prop("DropInPaths")
        assert prop("RootDirectory") == str(release)
        assert prop("ActiveState") == "inactive" and prop("UnitFileState") == "static"
    get("systemctl", "start", "--wait", "ztatement-edge@check.service")
    assert (
        get("systemctl", "show", "ztatement-edge@check", "-p", "Result", "--value")
        == "success"
    )
    assert not any(Path("/var/lib/ztatement-edge").iterdir())
    assert get("tailscale", "get", "shields-up") == "true"
    assert get("systemctl", "is-active", guard["unit"]) == "active"
    print(
        "PASS receiver edge",
        revision,
        "sha256",
        expected,
        "sandbox checked, unregistered, static",
    )
