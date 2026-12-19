"""Install a verified, immutable release in its own directory on the selected host."""

import grp
import hashlib
import io
import json
import os
import platform
import pwd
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
        try:
            from receiver_guard import names
        except ImportError:  # imported as ops.<module>
            from ops.receiver_guard import names

        assert os.uname().nodename.split(".")[0] == profile["receiverHost"]
        assert (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", names()["unit"]], check=False
            ).returncode
            == 0
        )

    def accept(folder):
        assert json.loads((folder / "ops/site.json").read_bytes()) == profile

    final, manifest = release(
        Path("/opt/ztatement/space-v1"), role, revision, data, accept
    )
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


def release(root, role, revision, data, accept=None, owner=0):
    """Unpack a bundle into root/revision once; a second call must find the same files."""
    os.umask(0o022)
    for d in (root.parent.parent, root.parent, root):
        d.mkdir(exist_ok=True, mode=0o755)
        assert (
            d.resolve() == d
            and d.stat().st_uid == owner
            and not d.stat().st_mode & 0o022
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
                and p.stat().st_uid == owner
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
        if accept is not None:
            accept(folder)
        verify(folder)
        if final.exists():
            assert {p.relative_to(folder) for p in folder.rglob("*")} == {
                p.relative_to(final) for p in final.rglob("*")
            }
            verify(final)
        else:
            folder.rename(final)
    return final, manifest


# Card authorization roles. Each config file is readable by the group its unit runs as.
CARD_ETC = "/etc/ztatement-card"
LEDGER = "/var/lib/ztatement-card-signer/ledger.db"
# The authorizer has no listener of its own: the receiver's MCP front reaches it over its socket.
AUTHORIZER_KEYS = {"state", "verifier", "bot", "signer", "relay", "webhook"}
# The receiver joins this group through a drop-in, which lets it, and no one else, open that socket.
FRONT = "ztatement-card-front"
DROP_IN = "ztatement-space.service.d"
PROVIDER = "/run/ztatement-card/provider.sock"
# Card statements carry the card source's fixed audience (source_reader.AUDIENCE), and the
# authorizer's verifier accepts no other. It is not the site profile's audience.
CARD_AUDIENCE = "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001"
CARD = {
    "card-source": {
        "python": "3.12",
        "users": ["ztatement-card-source"],
        "configs": {"source.json": "ztatement-card-source"},
        "imports": ["ztatement.source.source_relay", "ztatement.source.source_reader"],
    },
    "card-authorizer": {
        "python": "3.13",
        "users": ["ztatement-authorizer", "ztatement-signer", "ztatement-relay"],
        "groups": [FRONT],
        "configs": {
            "authorizer.json": "ztatement-authorizer",
            "verifier.json": "ztatement-authorizer",
            "signer.json": "ztatement-signer",
            "current.json": "ztatement-signer",
            "guard.json": "root",
        },
        "imports": [
            "ztatement.authorizer.server",
            "ztatement.approval.ct_signer",
            "ztatement.mcp.project_verify",
            "ztatement.source.source_relay",
        ],
    },
}


def card_configs(role, configs):
    """Check the operator's config files against the paths that the card units fix."""
    assert set(configs) == set(CARD[role]["configs"]), "config files"
    parsed = {name: json.loads(data) for name, data in configs.items()}
    assert all(isinstance(v, dict) for v in parsed.values()), "config objects"

    def within(path, folder):
        return Path(path).parent == Path(folder) and ".." not in Path(path).parts

    if role == "card-source":
        reader = parsed["source.json"]["reader"]
        assert reader["provider"] == PROVIDER, "provider socket"
        assert within(reader["index"], "/var/lib/ztatement-card-source"), "source index"
        return
    auth, signer, current, pins, guard = (
        parsed[n]
        for n in (
            "authorizer.json",
            "signer.json",
            "current.json",
            "verifier.json",
            "guard.json",
        )
    )
    assert set(auth) == AUTHORIZER_KEYS, "authorizer keys"
    assert auth["signer"] == "/run/ztatement-card-signer/sign.sock", "signer socket"
    assert auth["verifier"] == CARD_ETC + "/verifier.json", "verifier pins path"
    assert within(auth["state"], "/var/lib/ztatement-card-authorizer"), "state"
    assert signer["ledger"] == LEDGER, "ledger"
    assert signer["current"] == current["current"], "status socket"
    assert within(current["current"], "/run/ztatement-card-current"), "status socket"
    assert pins["profile"] == "account-only", "verifier profile"
    assert pins["audience"] == CARD_AUDIENCE, "verifier audience"
    assert {k: signer.get(k) for k in pins} == pins, "signer and verifier pins"
    relay = auth["relay"]
    assert all(relay[k] == current[k] for k in ("host", "port", "peer")), "relay"
    # The host guard opens only what this config names; its own checks run here too.
    from card_guard import plan

    plan(auth, guard, uid=lambda name: 0)


def owner_ids(user, group):
    return pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid


def install_card(
    role, final, configs, base=Path("/"), run=subprocess.run, ids=owner_ids
):
    """Create the users, verify the units, then place the configs, the empty ledger and the units.

    Enables and starts nothing, and generates no key, token or pin. A config or unit that
    already exists with other content is refused: replacing one is a deliberate step. The
    units are verified in the release, whose copies are byte-identical to the placed ones.
    For the authorizer this also places the receiver's drop-in, which takes effect when the
    receiver restarts.
    """
    spec = CARD[role]
    card_configs(role, configs)

    def host(path):
        return base / Path(path).relative_to("/")

    etc, system = host(CARD_ETC), host("/etc/systemd/system")
    assert system.is_dir()
    units = sorted(
        p
        for p in final.iterdir()
        if p.name.startswith("ztatement-card-") and p.suffix in (".service", ".socket")
    )
    drop_ins = sorted(final.glob("ztatement-card-*.conf"))
    placed = {etc / n: d for n, d in configs.items()}
    placed |= {system / u.name: u.read_bytes() for u in units}
    placed |= {system / DROP_IN / d.name: d.read_bytes() for d in drop_ins}
    for path, data in placed.items():
        assert not path.exists() or path.read_bytes() == data, f"{path} differs"
    test = "import sys;sys.path[:0]=['.','vendor'];import " + ",".join(spec["imports"])
    imported = run(
        ["runuser", "-u", "nobody", "--", "/usr/bin/python3", "-IB", "-c", test],
        cwd=final,
        check=False,
        capture_output=True,
    )
    if imported.returncode:
        print("import error", imported.stderr.decode().splitlines()[-1][:160])
        raise RuntimeError("role import failed")
    for group in spec.get("groups", []):
        try:
            ids("root", group)
        except KeyError:
            run(["groupadd", "--system", group], check=True)
    for user in spec["users"]:
        try:
            ids(user, user)
        except KeyError:
            run(
                ["useradd", "--system", "--user-group", "--no-create-home"]
                + ["--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", user],
                check=True,
            )
    check = run(
        ["systemd-analyze", "verify", *(str(u) for u in units)],
        check=False,
        capture_output=True,
    )
    assert check.returncode == 0, check.stderr

    def put(path, data, user, group, mode):
        """Create path with data unless it exists, then set its owner and mode."""
        if not path.exists():
            temp = path.with_name("." + path.name + ".new")
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            temp.rename(path)
        os.chown(path, *ids(user, group))
        path.chmod(mode)

    os.umask(0o022)
    etc.mkdir(exist_ok=True)
    os.chown(etc, *ids("root", "root"))
    etc.chmod(0o755)
    for name, data in configs.items():
        put(etc / name, data, "root", spec["configs"][name], 0o640)
    if role == "card-authorizer":
        ledger = host(LEDGER)
        ledger.parent.mkdir(exist_ok=True)
        os.chown(ledger.parent, *ids("ztatement-signer", "ztatement-signer"))
        ledger.parent.chmod(0o700)
        # An empty file is an empty SQLite database; put keeps an existing ledger's content.
        put(ledger, b"", "ztatement-signer", "ztatement-signer", 0o600)
    for unit in units:
        put(system / unit.name, unit.read_bytes(), "root", "root", 0o644)
    if drop_ins:
        (system / DROP_IN).mkdir(mode=0o755, exist_ok=True)
    for drop_in in drop_ins:
        put(
            system / DROP_IN / drop_in.name, drop_in.read_bytes(), "root", "root", 0o644
        )
    return [u.name for u in units]


def stage_card(role, revision, wanted, data, configs):
    """Install a card release and its host files, inactive: enabling a unit is a later step."""
    assert sys.flags.optimize == 0 and os.geteuid() == 0
    assert role in CARD and re.fullmatch(r"[0-9a-f]{40}", revision)
    assert sha(data) == wanted and platform.machine() == "x86_64"
    assert sys.version.split(".")[:2] == CARD[role]["python"].split(".")
    card_configs(role, configs)
    final, manifest = release(Path("/opt/ztatement/card-v1"), role, revision, data)
    units = install_card(role, final, configs)
    print(role, revision, "release verified", manifest, "units valid, not enabled:")
    print(" ".join(units), flush=True)
