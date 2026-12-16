"""Exercise only disposable release directories. Never accepts a deployment target."""

import json
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
files = json.loads((root / "tests/fixtures/central-files.json").read_bytes())


def manifest(path):
    return {
        str(f.relative_to(path)): sha256(f.read_bytes()).hexdigest()
        for f in path.rglob("*")
        if f.is_file()
    }


def rollback(target, expected):
    allowed = {target / name for name in expected}
    for name in expected:
        allowed.update(target / p for p in Path(name).parents if p != Path("."))
    if manifest(target) != expected or set(target.rglob("*")) != allowed:
        raise ValueError("changed release")
    for name in expected:
        (target / name).unlink()
    for folder in sorted(target.rglob("*"), reverse=True):
        folder.rmdir()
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
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, target / name)
        hashes = manifest(target)
        assert hashes == {n: sha256((root / n).read_bytes()).hexdigest() for n in names}
        installs[target] = hashes
        modules = (
            "ztatement.mcp.central, ztatement.approval.owner_portal, "
            "ztatement.source.source_relay, ztatement.approval.ct_signer"
            if host == "receiver"
            else "ztatement.source.source_relay, ztatement.source.source_reader"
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
                ["node", "--check", "adapters/rakazo/rakazo_provider.mjs"],
                cwd=target,
                check=True,
            )
        else:
            js = (
                (target / "ztatement/approval/review.html")
                .read_text()
                .split('<script nonce="NONCE">')[1]
                .split("</script>")[0]
            )
            subprocess.run(["node", "--check", "-"], input=js.encode(), check=True)
    source = base / "source/candidate"
    reader = "ztatement/source/source_reader.py"
    item = source / reader
    item.write_text("simulated drift")
    try:
        rollback(source, installs[source])
    except ValueError:
        pass
    else:
        raise AssertionError("unverified removal")
    shutil.copyfile(root / reader, item)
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
