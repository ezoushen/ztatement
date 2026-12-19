"""Atomically switch only the inactive, unbound Space unit between staged releases."""

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def switch(role, previous, selected):
    assert sys.flags.optimize == 0 and os.geteuid() == 0
    assert role in ("source", "receiver")
    target = Path("/etc/systemd/system/ztatement-space.service")
    assert target.resolve() == target and target.stat().st_uid == 0
    assert target.stat().st_mode & 0o777 == 0o644 and target.stat().st_nlink == 1

    def unbound():
        for item in ("binding.json", "peer.pem"):
            assert not os.path.lexists(Path("/etc/ztatement-space", item))
        for folder in ("/var/lib/ztatement-space", "/var/lib/private/ztatement-space"):
            assert not os.path.lexists(folder)
        for key, expected in (
            ("UnitFileState", "disabled"),
            ("ActiveState", "inactive"),
            ("DropInPaths", ""),
        ):
            assert (
                subprocess.check_output(
                    ["systemctl", "show", target.name, "-p", key, "--value"], text=True
                ).strip()
                == expected
            )
        if role == "receiver":
            try:
                from receiver_guard import names
            except ImportError:  # imported as ops.<module>
                from ops.receiver_guard import names

            subprocess.run(
                ["systemctl", "is-active", "--quiet", names()["unit"]], check=True
            )

    def verified(revision, manifest):
        assert re.fullmatch("[a-f0-9]{40}", revision)
        folder = Path("/opt/ztatement/space-v1", revision)
        assert folder.resolve() == folder and folder.stat().st_uid == 0
        assert (
            hashlib.sha256((folder / "MANIFEST").read_bytes()).hexdigest() == manifest
        )
        subprocess.run(
            ["sha256sum", "--quiet", "--check", "MANIFEST"], cwd=folder, check=True
        )
        assert (folder / "REVISION").read_text().strip() == revision
        assert (folder / "ROLE").read_text().strip() == role
        unit = folder / target.name
        assert (
            unit.resolve() == unit
            and unit.stat().st_uid == 0
            and not unit.stat().st_mode & 0o022
        )
        subprocess.run(
            ["systemd-analyze", "verify", str(unit)], capture_output=True, check=True
        )
        return unit.read_bytes()

    before = verified(*previous)
    after = verified(*selected)
    unbound()
    assert target.read_bytes() in (before, after)
    if target.read_bytes() != after:
        with tempfile.TemporaryDirectory(
            dir=target.parent, prefix=".ztatement-"
        ) as temp:
            new = Path(temp, target.name)
            with new.open("xb") as output:
                output.write(after)
                output.flush()
                os.fchmod(output.fileno(), 0o644)
                os.fsync(output.fileno())
            unbound()
            assert target.read_bytes() == before
            os.replace(new, target)
    assert target.read_bytes() == after
    unbound()
    print(
        "PASS",
        role,
        "disabled unit selects",
        selected[0],
        "no state, account or peer",
        flush=True,
    )
