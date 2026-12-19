"""The receiver guard's names: the defaults, a host's own names, refused files, and the tools that read them."""

import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import receiver_guard

HOST = {"unit": "host-guard", "table": "inet host_guard"}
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
    except (AssertionError, ValueError):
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
    for name in TOOLS:
        text = (root / "ops" / name).read_text()
        assert "receiver_guard import names" in text, name
        assert '"receiver-guard"' not in text and "receiver-guard.service" not in text
    print(
        "PASS every tool that checks the receiver guard reads its names from one place"
    )


if __name__ == "__main__":
    main()
