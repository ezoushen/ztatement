"""card_facts.sh lists the receiver guard's own nft table: the default without a names file, the host's
table with one, and none for a file ops/receiver_guard.py would refuse."""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import receiver_guard

SCRIPT = root / "ops/checks/card_facts.sh"
HOST = {"unit": "host-guard", "table": "inet host_guard"}
NFT = '#!/bin/sh\necho "nft $*"\n'


def facts(tmp, role, names):
    """Run the script with only a stub nft and python3 beyond the base system tools."""
    stubs = tmp / "bin"
    if not stubs.exists():
        stubs.mkdir()
        (stubs / "nft").write_text(NFT)
        (stubs / "nft").chmod(0o755)
        (stubs / "python3").symlink_to(sys.executable)
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "RECEIVER_GUARD_NAMES": str(names),
        "HOME": str(tmp),
    }
    run = subprocess.run(
        ["bash", str(SCRIPT), role],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp,
        timeout=60,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    return [
        line for line in run.stdout.splitlines() if line.startswith("nft ")
    ], run.stdout


def refused(path):
    try:
        receiver_guard.names(path)
    except ValueError:
        return True
    return False


def main():
    with TemporaryDirectory() as d:
        tmp = Path(d)
        names = tmp / "receiver-guard.json"
        listed, _ = facts(tmp, "authorizer", names)
        assert listed == ["nft list chain inet receiver_guard incoming"], listed
        names.write_text(json.dumps(HOST))
        listed, _ = facts(tmp, "authorizer", names)
        assert listed == ["nft list chain inet host_guard incoming"], listed
        listed, _ = facts(tmp, "rakazo", names)
        assert listed == []
        print(
            "PASS card_facts.sh lists the default guard table without a names file and the host's with one"
        )
        cases = {
            "table with a digit": HOST | {"table": "inet host_guard2"},
            "table with a command": HOST | {"table": "inet host_guard;flush"},
            "table of another family": HOST | {"table": "ip host_guard"},
            "unit with a command": HOST | {"unit": "x;reboot"},
            "extra key": HOST | {"chain": "incoming"},
            "a list": [HOST],
        }
        for label, value in cases.items():
            names.write_text(json.dumps(value))
            assert refused(names), label
            listed, out = facts(tmp, "authorizer", names)
            assert listed == [] and "(receiver guard names file refused)" in out, label
        names.write_text("{")
        assert facts(tmp, "authorizer", names)[0] == [], "invalid JSON"
        target = tmp / "target.json"
        target.write_text(json.dumps(HOST))
        names.unlink()
        names.symlink_to(target)
        assert refused(names) and facts(tmp, "authorizer", names)[0] == [], "a link"
        print(
            f"PASS card_facts.sh lists no table for {len(cases) + 2} names files the receiver guard refuses"
        )


if __name__ == "__main__":
    main()
