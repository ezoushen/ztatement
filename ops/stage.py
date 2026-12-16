"""Install a verified, immutable release in its own directory on the selected host."""

import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stage(role, revision, wanted, data):
    assert sys.flags.optimize == 0 and os.geteuid() == 0
    assert role in ("source", "receiver") and re.fullmatch(r"[0-9a-f]{40}", revision)
    assert sha(data) == wanted and platform.machine() == "x86_64"
    version = "3.12" if role == "source" else "3.13"
    assert sys.version.split(".")[:2] == version.split(".")
    profile = json.loads(Path(__file__).with_name("site.json").read_bytes())
    if role == "source":
        state = json.loads(
            subprocess.check_output(["tailscale", "status", "--peers=false", "--json"])
        )
        assert state["Self"]["DNSName"].split(".")[0] == profile["sourceHost"]
    else:
        assert os.uname().nodename.split(".")[0] == profile["receiverHost"]
        assert (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", "receiver-guard"], check=False
            ).returncode
            == 0
        )
    root = Path("/opt/ztatement/space-v1")
    os.umask(0o022)
    for d in (Path("/opt"), root.parent, root):
        d.mkdir(exist_ok=True, mode=0o755)
        assert (
            d.resolve() == d and d.stat().st_uid == 0 and not d.stat().st_mode & 0o022
        )
    final = root / revision
    assert not final.is_symlink()

    def verify(folder):
        assert sha((folder / "MANIFEST").read_bytes()) == manifest
        subprocess.run(
            ["sha256sum", "--quiet", "-c", "MANIFEST"],
            cwd=folder,
            check=True,
            capture_output=True,
        )
        for p in folder.rglob("*"):
            assert (
                not p.is_symlink()
                and p.stat().st_uid == 0
                and not p.stat().st_mode & 0o022
            )

    with tempfile.TemporaryDirectory(dir=root) as temp:
        folder = Path(temp) / "bundle"
        folder.mkdir()
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in z.namelist():
                dest = folder / name
                assert (
                    name and dest.resolve().is_relative_to(folder) and not dest.exists()
                )
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(z.read(name))
        manifest = sha((folder / "MANIFEST").read_bytes())
        assert (folder / "REVISION").read_text().strip() == revision
        assert (folder / "ROLE").read_text().strip() == role
        assert json.loads((folder / "ops/site.json").read_bytes()) == profile
        verify(folder)
        if final.exists():
            assert {p.relative_to(folder) for p in folder.rglob("*")} == {
                p.relative_to(final) for p in final.rglob("*")
            }
            verify(final)
        else:
            folder.rename(final)
    test = (
        "import sys;sys.path[:0]=['.','vendor'];"
        "from ztatement.runtime import watcher_runtime,delivery,space_watcher,observations"
    )
    if role == "receiver":
        test += ";from ztatement.mcp import central"
    run = subprocess.run(
        ["runuser", "-u", "nobody", "--", "/usr/bin/python3", "-IB", "-c", test],
        cwd=final,
        check=False,
        capture_output=True,
    )
    if run.returncode:
        print("import error", run.stderr.decode().splitlines()[-1][:160])
        raise RuntimeError("role import failed")
    check = subprocess.run(
        ["systemd-analyze", "verify", str(final / "ztatement-space.service")],
        capture_output=True,
        check=False,
    )
    assert check.returncode == 0
    print(role, revision, "release verified", manifest, "unit valid", flush=True)
