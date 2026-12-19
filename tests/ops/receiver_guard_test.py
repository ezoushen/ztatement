"""The receiver guard's names: the defaults, a host's own names, refused files, the edge unit, and the tools that read them."""

import json
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import edge_stage
import receiver_guard

HOST = {"unit": "host-guard", "table": "inet host_guard"}
NAMES_UNDER_O = (
    "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]);"
    "import receiver_guard; receiver_guard.names(Path(sys.argv[2]))"
)
TOOLS = (
    "stage.py",
    "switch_unit.py",
    "provision.py",
    "edge_stage.py",
    "standing_units.py",
    "direct_ingress.py",
)


def refused(path):
    try:
        receiver_guard.names(path)
    except ValueError:
        return True
    return False


def main():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "receiver-guard.json"
        assert receiver_guard.names(path) == {
            "unit": "receiver-guard",
            "table": "inet receiver_guard",
        }
        assert receiver_guard.names(path) is not receiver_guard.DEFAULT
        path.write_text(json.dumps(HOST))
        assert receiver_guard.names(path) == HOST
        assert receiver_guard.read(path) == (HOST, path.read_bytes())
        assert receiver_guard.read(Path(tmp) / "absent.json") == (
            receiver_guard.DEFAULT,
            None,
        )
        print(
            "PASS without a file the defaults; with one the host's own unit and table"
        )
        cases = {
            "extra key": HOST | {"chain": "incoming"},
            "missing table": {"unit": "host-guard"},
            "unit with a suffix": HOST | {"unit": "host-guard.service"},
            "unit with a command": HOST | {"unit": "x;reboot"},
            "unit in capitals": HOST | {"unit": "Host-guard"},
            "unit as a number": HOST | {"unit": 1},
            "table of another family": HOST | {"table": "ip host_guard"},
            "table with a command": HOST | {"table": "inet host_guard;flush"},
            "table with no name": HOST | {"table": "inet "},
            "table with a digit": HOST | {"table": "inet host_guard2"},
            "a list": [HOST],
        }
        for label, value in cases.items():
            path.write_text(json.dumps(value))
            assert refused(path), label
        path.write_text("{")
        assert refused(path), "invalid JSON"
        target = Path(tmp) / "target.json"
        target.write_text(json.dumps(HOST))
        path.unlink()
        path.symlink_to(target)
        assert refused(path), "a link"
        path.unlink()
        path.mkdir()
        assert refused(path), "a directory"
        print(f"PASS {len(cases) + 3} malformed or unsafe name files are refused")
        # The checks are explicit raises: python -O, which strips asserts, still refuses.
        path.rmdir()
        path.write_text(json.dumps(HOST | {"unit": "x;reboot"}))
        optimized = subprocess.run(
            [
                sys.executable,
                "-O",
                "-IB",
                "-c",
                NAMES_UNDER_O,
                str(root / "ops"),
                str(path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert (
            optimized.returncode != 0 and "ValueError: guard unit" in optimized.stderr
        )
        print("PASS a malformed file is refused under python -O too")
    template = (root / "ops/edge/ztatement-edge@.service").read_text()
    revision = "a" * 40
    for guard in (receiver_guard.DEFAULT, HOST):
        unit = edge_stage.render(template, revision, guard)
        lines = unit.splitlines()
        service = guard["unit"] + ".service"
        assert f"After=network-online.target {service}" in lines, guard
        assert f"Requisite={service}" in lines, guard
        assert "@" not in unit.replace("%i", "") and revision in unit
    assert "receiver-guard" not in edge_stage.render(template, revision, HOST)
    for label, args in {
        "unchecked guard": (
            template,
            revision,
            HOST | {"unit": "x\nExecStartPre=/bin/sh"},
        ),
        "short revision": (template, "a" * 39, HOST),
        "template with a fixed guard": (
            template.replace("@GUARD@", "receiver-guard"),
            revision,
            HOST,
        ),
    }.items():
        try:
            edge_stage.render(*args)
        except ValueError:
            continue
        raise AssertionError(label)
    print(
        "PASS the edge unit requires and follows the host's guard unit, never a fixed one"
    )
    for name in TOOLS:
        text = (root / "ops" / name).read_text()
        assert re.search(r"from receiver_guard import (\w+, )*(names|read)\b", text), (
            name
        )
        assert '"receiver-guard"' not in text and "receiver-guard.service" not in text
    print(
        "PASS every tool that checks the receiver guard reads its names from one place"
    )


if __name__ == "__main__":
    main()
