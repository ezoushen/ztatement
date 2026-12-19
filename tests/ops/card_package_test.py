"""Build the card bundles from a disposable repository copy and prove each one runs on its own files."""

import io
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import zipfile
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import card_launch
import package


def key():
    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    return Ed25519PrivateKey.generate().public_key().public_bytes(*raw).hex()


PINS = {
    "profile": "account-only",
    "issuer": "space",
    "subject": "owner",
    "conversation": "thread",
    "audience": "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
    "signer": key(),
    "source": key(),
}
PROGRAMS = {
    "card-source": ["ztatement.source.source_relay", "ztatement.source.source_reader"],
    "card-authorizer": [
        "ztatement.authorizer.server",
        "ztatement.approval.ct_signer",
        "ztatement.mcp.project_verify",
        "ztatement.source.source_relay",
    ],
}
# The origin unit runs the supervisor, as root, outside the launcher.
SUPERVISED = {
    "ztatement-card-origin.service": {"ExecStart": "start", "ExecStopPost": "stop"}
}
COMMANDS = {
    "ztatement-card-authorizer.service": [
        "authorizer",
        "/etc/ztatement-card/authorizer.json",
    ],
    "ztatement-card-signer@.service": ["signer", "/etc/ztatement-card/signer.json"],
    "ztatement-card-current.service": [
        "relay",
        "current",
        "/etc/ztatement-card/current.json",
    ],
    "ztatement-card-source.service": [
        "relay",
        "source",
        "/etc/ztatement-card/source.json",
    ],
}
CLOSURE = """
import importlib, sys
from pathlib import Path
bundle, checkout = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
prefix = Path(sys.prefix).resolve()
sys.path[:] = [
    p for p in sys.path
    if not Path(p or ".").resolve().is_relative_to(checkout)
    or Path(p).resolve().is_relative_to(prefix)
]
sys.path.insert(0, str(bundle))
for name in sys.argv[3:]:
    importlib.import_module(name)
for name, module in sorted(sys.modules.items()):
    if name.split(".")[0] == "ztatement":
        assert Path(module.__file__).resolve().is_relative_to(bundle), name
print("closed")
"""
# The origin entry point imports with only its own bundle, and the supervisor reads the bundle's profile.
ORIGIN = """
import importlib.util, sys
from pathlib import Path
bundle = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("card_supervisor", bundle / "ops/card_supervisor.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
assert module.root == bundle.resolve() and module.SPACE == sys.argv[2]
print("supervisor bound")
"""
ENTRY = """
import { pathToFileURL } from "node:url";
const origin = await import(pathToFileURL(process.argv[1]).href);
console.log(origin.PURPOSE, typeof origin.startCardOrigin);
"""
# The base interpreter has no site packages of ours, so the verifier starts only through the launcher.
VERIFIER = """
import asyncio, sys
from pathlib import Path
bundle = Path(sys.argv[1])
sys.path[:0] = [str(bundle), str(bundle / "vendor")]
from ztatement.authorizer.server import Chain

async def main():
    async with Chain(None, None, Path(sys.argv[2])).verifier():
        print("verifier ready")

asyncio.run(main())
"""


def run(*args, check=False, **kwargs):
    return subprocess.run(args, check=check, capture_output=True, text=True, **kwargs)


def refused(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except (AssertionError, ValueError):
        return True
    return False


def repository(base):
    names = sorted(
        {n for r in package.card for n in package.card[r] + package.card_units[r]}
    )
    repo = base / "repo"
    for name in names:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, repo / name)
    env = os.environ | {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@invalid",
    }
    for command in (["init", "-q"], ["add", "."], ["commit", "-qm", "card"]):
        subprocess.run(["git", *command], cwd=repo, check=True, env=env)
    revision = run("git", "rev-parse", "HEAD", cwd=repo, check=True).stdout.strip()
    return repo, revision


def check(role, revision, archive, base, profile, name):
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        files = {name: z.read(name) for name in z.namelist()}
    lines = files.pop("MANIFEST").decode().splitlines()
    listed = dict(reversed(line.split("  ", 1)) for line in lines)
    assert listed == {k: sha256(v).hexdigest() for k, v in files.items()}
    assert files["ROLE"] == (role + "\n").encode()
    assert files["REVISION"] == (revision + "\n").encode()
    assert "vendor/cryptography/__init__.py" in files
    assert "vendor/bin/tool" not in files
    shipped = [Path(n).name for n in package.card_units[role]]
    units = [u for u in shipped if u.endswith((".service", ".socket"))]
    assert sorted(n for n in files if n.endswith((".service", ".socket"))) == sorted(
        units
    )
    # The receiver's drop-in, which lets it open the authorizer's socket, ships with the authorizer.
    drop_ins = sorted(n for n in files if n.endswith(".conf"))
    assert drop_ins == (
        ["ztatement-card-front.conf"] if role == "card-authorizer" else []
    )
    if drop_ins:
        assert files[drop_ins[0]].decode().splitlines()[-2:] == [
            "[Service]",
            "SupplementaryGroups=ztatement-card-front",
        ]
    release = f"/opt/ztatement/card-v1/{revision}/"
    started = [u for u in units if "ExecStart=" in files[u].decode()]
    assert started == [u for u in units if u in COMMANDS | SUPERVISED]
    for unit in units:
        text = files[unit].decode()
        assert "@" not in text.replace("signer@.service", "")
        for line in text.splitlines():
            key, _, value = line.partition("=")
            if unit in SUPERVISED and key in SUPERVISED[unit]:
                command = [
                    "/usr/bin/python3",
                    "-IB",
                    release + "ops/card_supervisor.py",
                ]
                assert value.split() == [*command, SUPERVISED[unit][key]]
                assert "ops/card_supervisor.py" in files
            elif line.startswith("ExecStart="):
                words = line.removeprefix("ExecStart=").split()
                assert words[:3] == [
                    "/usr/bin/python3",
                    "-IB",
                    release + "ops/card_launch.py",
                ]
                assert words[3:] == COMMANDS[unit]
                assert card_launch.PROGRAMS[words[3]] in files
            if line.startswith("WorkingDirectory="):
                assert line == "WorkingDirectory=" + release.rstrip("/")
    # Only the source runs the card provider, so only it carries a site profile.
    if role == "card-source":
        assert json.loads(files["ops/site.json"]) == profile
    else:
        assert "ops/site.json" not in files
    # The authorizer's unit opens and closes the host guard with this program, as root.
    assert ("ops/card_guard.py" in files) == (role == "card-authorizer")
    folder = base / name
    for path, data in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_bytes(data)
    closure = run(
        sys.executable,
        "-IB",
        "-c",
        CLOSURE,
        str(folder),
        str(root),
        *PROGRAMS[role],
        cwd=base,
    )
    assert closure.stdout.strip() == "closed", closure.stderr
    shutil.rmtree(folder / "vendor")
    (folder / "vendor").symlink_to(Path(sysconfig.get_path("purelib")))
    base = sys._base_executable
    started = run(
        base, "-IB", str(folder / "ops/card_launch.py"), "relay", "parent", "/-"
    )
    assert "FileNotFoundError" in started.stderr, started.stderr
    if role == "card-source":
        entry = run(
            "node",
            "--input-type=module",
            "-e",
            ENTRY,
            str(folder / "adapters/rakazo/card_origin.mjs"),
            cwd=folder.parent,
        )
        assert entry.stdout.split() == ["card-authorization", "function"], entry.stderr
        assert (
            run("node", "--check", str(folder / "ops/card_origin.mjs")).returncode == 0
        )
        origin = run(
            base, "-IB", "-c", ORIGIN, str(folder), profile["space"], cwd=folder.parent
        )
        assert origin.stdout.strip() == "supervisor bound", origin.stderr
    if role == "card-authorizer":
        assert run(base, "-IB", "-c", "import mcp").returncode == 1
        pins = folder.parent / "verifier.json"
        pins.write_text(json.dumps(PINS))
        ready = run(base, "-IB", "-c", VERIFIER, str(folder), str(pins), timeout=60)
        assert ready.stdout.strip() == "verifier ready", ready.stderr


def main():
    for args in ([], ["authorizer"], ["unknown", "x"]):
        result = run(sys.executable, "-IB", str(root / "ops/card_launch.py"), *args)
        assert result.returncode == 1 and "usage: card_launch.py" in result.stderr
    with TemporaryDirectory() as temp:
        base = Path(temp)
        vendor = base / "vendor"
        (vendor / "cryptography").mkdir(parents=True)
        (vendor / "cryptography/__init__.py").write_text("")
        (vendor / "bin").mkdir()
        (vendor / "bin/tool").write_text("")
        repo, revision = repository(base)
        here = Path.cwd()
        os.chdir(repo)
        try:
            default = json.loads((repo / "ops/site.json").read_bytes())
            for role in package.card:
                archive = package.bundle(role, revision, vendor)
                assert archive == package.bundle(role, revision, vendor)
                check(role, revision, archive, base, default, role)
                print("PASS", role, "bundle")
            bound = default | {"space": "bound-space", "sourceHost": "bound-source"}
            archive = package.bundle(
                "card-source", revision, vendor, site=json.dumps(bound)
            )
            check("card-source", revision, archive, base, bound, "card-source-bound")
            print("PASS card-source bundle binds a reviewed site profile")
            for site in (
                "{}",
                json.dumps(default | {"space": ""}),
                json.dumps(default | {"extra": "x"}),
            ):
                assert refused(
                    package.bundle, "card-source", revision, vendor, site=site
                )
            assert refused(
                package.bundle,
                "card-authorizer",
                revision,
                vendor,
                site=json.dumps(bound),
            )
            print(
                "PASS card-source refuses an invalid site profile, card-authorizer any"
            )
        finally:
            os.chdir(here)
    print("PASS card launcher usage")


if __name__ == "__main__":
    main()
