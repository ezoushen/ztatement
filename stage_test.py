"""Exercise only disposable release directories. Never accepts a deployment target."""

import json
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parent
files = json.loads((root / "candidate/central-files.json").read_bytes())


def manifest(path):
    return {
        f.name: sha256(f.read_bytes()).hexdigest()
        for f in path.iterdir()
        if f.is_file()
    }


def rollback(target, expected):
    if manifest(target) != expected or set(target.iterdir()) != {
        target / n for n in expected
    }:
        raise ValueError("changed release")
    for name in expected:
        (target / name).unlink()
    target.rmdir()


def rehearse(base):
    installs = {}
    for host, names in files.items():
        home = base / host
        home.mkdir()
        (home / "prior").write_text("disabled")
        (home / "ledger").write_text("preserve")
        target = home / "candidate"
        target.mkdir()
        for name in names:
            shutil.copyfile(root / name, target / name)
        hashes = manifest(target)
        assert hashes == {n: sha256((root / n).read_bytes()).hexdigest() for n in names}
        installs[target] = hashes
        modules = (
            "central, owner_portal, source_relay, ct_signer"
            if host == "receiver"
            else "source_relay, source_reader"
        )
        subprocess.run(
            [
                sys.executable,
                "-IB",
                "-c",
                "import sys;sys.path.insert(0,'.');import " + modules,
            ],
            cwd=target,
            check=True,
        )
        if host == "source":
            subprocess.run(
                ["node", "--check", "rakazo_provider.mjs"], cwd=target, check=True
            )
        else:
            js = (
                (target / "review.html")
                .read_text()
                .split('<script nonce="NONCE">')[1]
                .split("</script>")[0]
            )
            subprocess.run(["node", "--check", "-"], input=js.encode(), check=True)
    item = base / "source/candidate/source_reader.py"
    item.write_text("simulated drift")
    try:
        rollback(item.parent, installs[item.parent])
    except ValueError:
        pass
    else:
        raise AssertionError("unverified removal")
    shutil.copyfile(root / item.name, item)
    for target, hashes in installs.items():
        rollback(target, hashes)
        assert not target.exists()
        assert (target.parent / "ledger").read_text() == "preserve"
        assert (target.parent / "prior").read_text() == "disabled"
    print(
        "PASS simulated receiver and source staging, isolated imports, JS syntax, drift stop, rollback, preserved state"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory() as tmp:
        rehearse(Path(tmp))
